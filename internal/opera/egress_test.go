package opera

import (
	"context"
	"errors"
	"fmt"
	io "io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NeozonS/hola-proxy/internal/log"
	"github.com/NeozonS/hola-proxy/internal/opera/dialer"
	"github.com/NeozonS/hola-proxy/internal/opera/seclient"
)

// nopDialer stands in for a SurfEasy upstream: it only knows its address.
type nopDialer struct{ addr string }

func (d nopDialer) Dial(string, string) (net.Conn, error) { return nil, errors.New("nop") }
func (d nopDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("nop")
}

// newTestEgress builds an Egress the way NewEgress leaves it: the first
// endpoint selected, the rest available for Switch. Every geo is marked as
// loaded so Switch never reaches for the (absent) API client.
func newTestEgress(addrs ...string) *Egress {
	e := &Egress{
		logger:     log.NewCondLogger(stdlog.New(io.Discard, "", 0), log.DEBUG),
		timeout:    5 * time.Second,
		known:      make(map[string]bool),
		geosLoaded: map[string]bool{"EU": true, "AMERICA": true, "ASIA": true},
	}
	for _, a := range addrs {
		d := dialer.ContextDialer(nopDialer{a})
		e.endpoints = append(e.endpoints, egressEndpoint{addr: a, geo: "EU", d: d})
		e.known[a] = true
	}
	first := e.endpoints[0].d
	e.current.Store(&first)
	addr := e.endpoints[0].addr
	e.endpoint.Store(&addr)
	e.used = map[string]bool{addr: true}
	return e
}

func TestEgressSwitchTriesEveryOtherEndpointOnce(t *testing.T) {
	e := newTestEgress("a:443", "b:443", "c:443")
	seen := map[string]bool{"a:443": true}
	for i := 1; i <= 2; i++ {
		if !e.Switch() {
			t.Fatalf("Switch #%d returned false while endpoints were left", i)
		}
		got := e.Endpoint()
		if seen[got] {
			t.Fatalf("Switch returned %s, which was already tried before Reset", got)
		}
		seen[got] = true
		// The dialer in use must follow the reported endpoint.
		if cur := (*e.current.Load()).(nopDialer).addr; cur != got {
			t.Fatalf("current dialer is %s but Endpoint() reports %s", cur, got)
		}
	}
	if e.Switch() {
		t.Fatalf("Switch returned true after every endpoint had been tried (current %s)", e.Endpoint())
	}

	// Reset makes the other endpoints available again; the one in use is
	// not handed out a second time in a row.
	inUse := e.Endpoint()
	e.Reset()
	if !e.Switch() {
		t.Fatal("Switch returned false right after Reset")
	}
	if got := e.Endpoint(); got == inUse {
		t.Fatalf("Switch after Reset returned the endpoint already in use (%s)", got)
	}
}

func TestEgressSwitchSingleEndpoint(t *testing.T) {
	e := newTestEgress("only:443")
	if e.Switch() {
		t.Fatal("Switch returned true with a single endpoint and no geo left to load")
	}
	e.Reset()
	if e.Switch() {
		t.Fatal("Switch returned true with a single endpoint after Reset")
	}
	if e.Endpoint() != "only:443" {
		t.Fatalf("endpoint changed to %q unexpectedly", e.Endpoint())
	}
}

// Once every node of the configured geo is banned, Switch pulls in the other
// geos one at a time, and gives up only when all three are exhausted.
func TestEgressSwitchExtendsPoolWithOtherGeos(t *testing.T) {
	geoIP := map[string]string{"AMERICA": "10.0.1.1", "ASIA": "10.0.2.2"}
	var asked []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/discover") {
			http.NotFound(w, r)
			return
		}
		_ = r.ParseForm()
		// requested_geo arrives as `"GEO",,`
		geo := strings.Trim(strings.Split(r.PostForm.Get("requested_geo"), ",")[0], `"`)
		asked = append(asked, geo)
		fmt.Fprintf(w, `{"data":{"ips":[{"ip":%q,"ports":[443]}]},"return_code":{"0":"OK"}}`, geoIP[geo])
	}))
	t.Cleanup(ts.Close)

	sc, err := seclient.NewSEClient("user", "secret", http.DefaultTransport)
	if err != nil {
		t.Fatal(err)
	}
	sc.Settings.Endpoints.Discover = ts.URL + "/discover"

	e := newTestEgress("eu-node:443")
	e.client = sc
	e.geosLoaded = map[string]bool{"EU": true}

	for i, want := range []string{"10.0.1.1:443", "10.0.2.2:443"} {
		if !e.Switch() {
			t.Fatalf("Switch #%d returned false with geos still unloaded", i+1)
		}
		if got := e.Endpoint(); got != want {
			t.Fatalf("Switch #%d went to %s, want %s", i+1, got, want)
		}
	}
	if e.Switch() {
		t.Fatal("Switch returned true after every geo had been loaded")
	}
	if strings.Join(asked, ",") != "AMERICA,ASIA" {
		t.Fatalf("geos requested from the API: %v, want AMERICA then ASIA", asked)
	}
	// The extended pool survives a Reset: a retry after a ban cooldown may
	// land on any node of it except the one in use.
	e.Reset()
	if !e.Switch() {
		t.Fatal("Switch returned false after Reset although the pool holds other nodes")
	}
	if got := e.Endpoint(); got == "10.0.2.2:443" {
		t.Fatalf("Switch after Reset returned the endpoint already in use (%s)", got)
	}
}

// A node served for two geos is pooled once.
func TestEgressAddEndpointsDedupes(t *testing.T) {
	e := newTestEgress("shared:443")
	e.addEndpoints("AMERICA", []seclient.SEIPEntry{{IP: "shared", Ports: []uint16{443}}, {IP: "10.9.9.9", Ports: []uint16{443}}})
	if len(e.endpoints) != 2 {
		t.Fatalf("pool has %d endpoints, want 2 (shared one not duplicated)", len(e.endpoints))
	}
}
