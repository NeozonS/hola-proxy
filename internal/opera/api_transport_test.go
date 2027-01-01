package opera

import (
	"context"
	"crypto/md5" //nolint:gosec // the challenge the digest library answers is MD5
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/NeozonS/hola-proxy/internal/opera/seclient"
	"github.com/NeozonS/hola-proxy/internal/surfclient"
)

// digestFields splits an "Authorization: Digest k=v, k="v"" value.
func digestFields(t *testing.T, header string) map[string]string {
	t.Helper()
	value, ok := strings.CutPrefix(header, "Digest ")
	if !ok {
		t.Fatalf("Authorization = %q, want a Digest response", header)
	}
	fields := make(map[string]string)
	for _, part := range strings.Split(value, ",") {
		key, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			t.Fatalf("bad Authorization field %q in %q", part, header)
		}
		fields[key] = strings.Trim(val, `"`)
	}
	return fields
}

// SurfEasy's API authenticates by HTTP Digest on top of the transport
// egress.NewEgress hands to seclient. The transport is the Opera-identity
// browser client: the challenge must be answered through it, the request
// body replayed on the retry, and SurfEasy must see one coherent browser.
func TestSurfEasyAPIClientOverBrowserTransport(t *testing.T) {
	const (
		apiUser, apiSecret = defaultAPILogin, defaultAPISecret
		realm, nonce       = "surfeasy", "n0nce-test"
	)
	release, _ := surfclient.OperaVersion()

	var (
		mu              sync.Mutex
		unauthenticated int
		authorized      []http.Header
	)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if header == "" {
			mu.Lock()
			unauthenticated++
			mu.Unlock()
			w.Header().Set("WWW-Authenticate",
				fmt.Sprintf(`Digest realm=%q, qop="auth", nonce=%q, opaque="op", algorithm=MD5`, realm, nonce))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f := digestFields(t, header)
		md5hex := func(s string) string { sum := md5.Sum([]byte(s)); return hex.EncodeToString(sum[:]) } //nolint:gosec
		ha1 := md5hex(apiUser + ":" + realm + ":" + apiSecret)
		ha2 := md5hex(r.Method + ":" + r.URL.RequestURI())
		want := md5hex(strings.Join([]string{ha1, f["nonce"], f["nc"], f["cnonce"], f["qop"], ha2}, ":"))
		if f["username"] != apiUser || f["nonce"] != nonce || f["uri"] != r.URL.RequestURI() || f["qop"] != "auth" || f["response"] != want {
			t.Errorf("bad digest response for %s %s: %s", r.Method, r.URL.RequestURI(), header)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		authorized = append(authorized, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v4/register_device":
			io.WriteString(w, `{"return_code":{"0":"OK"},"data":{"client_type":"se0316","device_id":"dev-123","device_password":"pw-1"}}`)
		case "/v4/device_generate_password":
			io.WriteString(w, `{"return_code":{"0":"OK"},"data":{"device_password":"pw-2"}}`)
		default:
			t.Errorf("unexpected API call %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())

	api := surfclient.NewOpera(surfclient.Options{
		RootCAs: roots,
		Headers: map[string]string{"Accept": "application/json"},
	})
	if api.Transport == nil {
		t.Fatal("the Opera-identity client carries no transport to wrap")
	}
	client, err := seclient.NewSEClient(apiUser, apiSecret, api.Transport)
	if err != nil {
		t.Fatal(err)
	}
	client.Settings.Endpoints.RegisterDevice = ts.URL + "/v4/register_device"
	client.Settings.Endpoints.DeviceGeneratePassword = ts.URL + "/v4/device_generate_password"

	if err := client.RegisterDevice(context.Background()); err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	if err := client.DeviceGeneratePassword(context.Background()); err != nil {
		t.Fatalf("DeviceGeneratePassword: %v", err)
	}
	if client.AssignedDeviceID != "dev-123" || client.DevicePassword != "pw-2" {
		t.Fatalf("device %q with password %q, want dev-123 / pw-2", client.AssignedDeviceID, client.DevicePassword)
	}

	mu.Lock()
	defer mu.Unlock()
	// The challenge is taken once and reused; only the first request goes out
	// without credentials.
	if unauthenticated != 1 || len(authorized) != 2 {
		t.Fatalf("%d unauthenticated and %d authorized requests, want 1 and 2", unauthenticated, len(authorized))
	}
	for i, h := range authorized {
		for name, want := range map[string]string{
			"User-Agent":          surfclient.OperaWindowsUA(),
			"SE-Client-Version":   "Stable " + release,
			"SE-Operating-System": "Windows",
			"Accept":              "application/json",
			"Content-Type":        "application/x-www-form-urlencoded",
			"Sec-Fetch-Site":      "none",
		} {
			if got := h.Get(name); got != want {
				t.Errorf("request %d: %s = %q, want %q", i, name, got, want)
			}
		}
		if ch := h.Get("Sec-Ch-Ua"); !strings.Contains(ch, `"Opera";v="`) || strings.Contains(ch, "Google Chrome") {
			t.Errorf("request %d: Sec-Ch-Ua = %q, want Opera's brands", i, ch)
		}
	}
}
