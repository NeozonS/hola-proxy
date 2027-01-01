package chrometls

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"codeberg.org/enetx/surf/profiles/chrome"
	"codeberg.org/enetx/surf/profiles/chrome/desktop"
	utls "codeberg.org/enetx/utls"

	"github.com/NeozonS/hola-proxy/internal/surfclient"
	"github.com/NeozonS/hola-proxy/internal/testpki"
)

const testPeerName = "proxy.test"

// newTLSServer is a TLS peer that reports every handshake it sees and
// greets the client with a line, so post-handshake records (session
// tickets) are read by the client.
func newTLSServer(t *testing.T, cert tls.Certificate) (addr string, states chan tls.ConnectionState) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	states = make(chan tls.ConnectionState, 16)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				conn := tls.Server(raw, cfg)
				raw.SetDeadline(time.Now().Add(10 * time.Second))
				if err := conn.Handshake(); err != nil {
					return
				}
				states <- conn.ConnectionState()
				io.WriteString(conn, "ready\n")
				conn.Read(make([]byte, 1))
			}(raw)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), states
}

func dialTestPeer(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func readGreeting(t *testing.T, conn io.Reader) {
	t.Helper()
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || line != "ready\n" {
		t.Fatalf("unexpected greeting from test server: %q, %v", line, err)
	}
}

func TestHiddenSNIAndResumption(t *testing.T) {
	client := New()
	pki := testpki.New(t, testPeerName)
	addr, states := newTLSServer(t, pki.Leaf)
	ctx := context.Background()
	hidden := Options{VerifyName: testPeerName, Roots: pki.Roots}

	// Full handshake with the server name kept out of the ClientHello.
	first, err := client.Handshake(ctx, dialTestPeer(t, addr), hidden)
	if err != nil {
		t.Fatalf("first handshake: %v", err)
	}
	if first.ConnectionState().DidResume {
		t.Fatal("first handshake unexpectedly resumed a session")
	}
	readGreeting(t, first)
	if st := <-states; st.ServerName != "" {
		t.Fatalf("server saw SNI %q although it must be hidden", st.ServerName)
	}
	first.Close()

	// The next connection to the same peer resumes it.
	second, err := client.Handshake(ctx, dialTestPeer(t, addr), hidden)
	if err != nil {
		t.Fatalf("second handshake: %v", err)
	}
	if !second.ConnectionState().DidResume {
		t.Fatal("second handshake did not resume the session from the ticket store")
	}
	readGreeting(t, second)
	if st := <-states; !st.DidResume {
		t.Fatal("server did not observe the resumption the client reported")
	}
	second.Close()

	// A resumed session is verified again: with the issuer missing from the
	// roots the handshake must still fail. The client checks before it sends
	// its Finished, so the server never completes this one.
	untrusted := hidden
	untrusted.Roots = x509.NewCertPool()
	rejected, err := client.handshake(ctx, dialTestPeer(t, addr), untrusted)
	if err == nil {
		rejected.Close()
		t.Fatal("resumed handshake was accepted without a trust anchor")
	}
	if !rejected.ConnectionState().DidResume {
		rejected.Close()
		t.Fatalf("the rejected handshake was expected to be a resumption: %v", err)
	}
	rejected.Close()
}

func TestVerificationAndVisibleSNI(t *testing.T) {
	client := New()
	pki := testpki.New(t, testPeerName)
	addr, states := newTLSServer(t, pki.Leaf)
	ctx := context.Background()

	other := testpki.New(t, testPeerName).Roots
	// Wrong trust anchor on a full handshake. The server never completes this
	// handshake: the client aborts on the certificate before it confirms.
	untrusted := Options{VerifyName: testPeerName, Roots: other}
	if _, err := client.Handshake(ctx, dialTestPeer(t, addr), untrusted); err == nil {
		t.Fatal("handshake accepted a certificate from an unrelated CA")
	}

	// With the SNI sent, the server sees it and the certificate matches it.
	visible := Options{SNI: testPeerName, VerifyName: testPeerName, Roots: pki.Roots}
	conn, err := client.Handshake(ctx, dialTestPeer(t, addr), visible)
	if err != nil {
		t.Fatalf("handshake with visible SNI: %v", err)
	}
	if st := <-states; st.ServerName != testPeerName {
		t.Fatalf("server saw SNI %q, want %q", st.ServerName, testPeerName)
	}
	conn.Close()
}

func TestTuneVerifySeesPeerChain(t *testing.T) {
	client := New()
	pki := testpki.New(t, testPeerName)
	addr, _ := newTLSServer(t, pki.Leaf)

	seen := 0
	tuned := Options{
		VerifyName: testPeerName,
		Roots:      pki.Roots,
		TuneVerify: func(opts *x509.VerifyOptions, chain []*x509.Certificate) {
			seen++
			// The test server sends its leaf only; the issuer sits in the roots.
			if len(chain) != 1 || chain[0].DNSNames[0] != testPeerName {
				t.Errorf("peer chain passed to TuneVerify: %v", chain)
			}
			// A wrong name set here must decide the outcome.
			opts.DNSName = "other.test"
		},
	}
	if _, err := client.Handshake(context.Background(), dialTestPeer(t, addr), tuned); err == nil {
		t.Fatal("TuneVerify had no effect on the verification result")
	}
	if seen != 1 {
		t.Fatalf("TuneVerify ran %d times, want 1", seen)
	}
}

type clientHello struct {
	sni        string
	ciphers    []uint16
	extensions []uint16 // in wire order, GREASE removed
}

func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a
}

// readClientHello assembles the first handshake message from the records on
// the wire and decodes the fields the parity test compares.
func readClientHello(conn net.Conn) (*clientHello, error) {
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var handshake bytes.Buffer
	r := bufio.NewReader(conn)
	var msg []byte
	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(r, hdr); err != nil {
			return nil, err
		}
		if hdr[0] != 22 {
			return nil, fmt.Errorf("unexpected record type %d", hdr[0])
		}
		record := make([]byte, int(hdr[3])<<8|int(hdr[4]))
		if _, err := io.ReadFull(r, record); err != nil {
			return nil, err
		}
		handshake.Write(record)
		if b := handshake.Bytes(); len(b) >= 4 {
			if n := int(b[1])<<16 | int(b[2])<<8 | int(b[3]); len(b) >= n+4 {
				msg = b[:n+4]
				break
			}
		}
	}
	if msg[0] != 1 {
		return nil, fmt.Errorf("unexpected handshake type %d", msg[0])
	}
	body := msg[4:]
	u16 := func() (uint16, bool) {
		if len(body) < 2 {
			return 0, false
		}
		v := binary.BigEndian.Uint16(body)
		body = body[2:]
		return v, true
	}
	if len(body) < 34 {
		return nil, errors.New("truncated client hello")
	}
	body = body[34:]
	if len(body) < 1 || len(body) < 1+int(body[0]) {
		return nil, errors.New("truncated session id")
	}
	body = body[1+int(body[0]):]
	n, ok := u16()
	if !ok || len(body) < int(n) || n%2 != 0 {
		return nil, errors.New("truncated cipher suites")
	}
	hello := &clientHello{}
	for end := len(body) - int(n); len(body) > end; {
		c, _ := u16()
		if !isGREASE(c) {
			hello.ciphers = append(hello.ciphers, c)
		}
	}
	if len(body) < 1 || len(body) < 1+int(body[0]) {
		return nil, errors.New("truncated compression methods")
	}
	body = body[1+int(body[0]):]
	if total, ok := u16(); !ok || len(body) < int(total) {
		return nil, errors.New("truncated extensions")
	}
	for len(body) >= 4 {
		typ, _ := u16()
		length, _ := u16()
		if len(body) < int(length) {
			return nil, errors.New("truncated extension")
		}
		data := body[:length]
		body = body[length:]
		if isGREASE(typ) {
			continue
		}
		hello.extensions = append(hello.extensions, typ)
		if typ == 0 && len(data) >= 5 {
			nameLen := int(data[3])<<8 | int(data[4])
			hello.sni = string(data[5 : 5+nameLen])
		}
	}
	return hello, nil
}

// newCaptureServer accepts connections only to record their ClientHello.
func newCaptureServer(t *testing.T) (addr string, hellos chan *clientHello) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hellos = make(chan *clientHello, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if hello, err := readClientHello(conn); err == nil {
					hellos <- hello
				}
			}(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), hellos
}

func TestClientHelloMatchesAPIProfile(t *testing.T) {
	client := New()
	addr, hellos := newCaptureServer(t)

	var ours []*clientHello
	for range 3 {
		// The capture server never answers, so the handshake itself fails.
		// The ClientHello is on the wire before that.
		conn, err := client.Handshake(context.Background(), dialTestPeer(t, addr),
			Options{SNI: testPeerName, VerifyName: testPeerName, Roots: x509.NewCertPool()})
		if err == nil {
			conn.Close()
			t.Fatal("handshake unexpectedly succeeded against a server that never replies")
		}
		ours = append(ours, <-hellos)
	}

	// Ground truth: what the surf-backed API client sends to the same name.
	api := surfclient.New(surfclient.Options{
		Dialer:  dialerFunc(func(ctx context.Context, _, _ string) (net.Conn, error) { return net.Dial("tcp", addr) }),
		RootCAs: x509.NewCertPool(),
	})
	defer api.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+testPeerName+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	api.Do(req)
	theirs := <-hellos

	// The template of the handshake is the template of the impersonated
	// profile. The template is a set of extensions: the factory permutes
	// their order on every call, as Chrome does per connection.
	template := chrome.Desktop.HelloSpec
	if template == nil {
		t.Fatal("chrome.Desktop carries no ClientHello template")
	}
	got, want := desktop.NewClientHelloSpec(), *template
	if got.TLSVersMin != want.TLSVersMin || got.TLSVersMax != want.TLSVersMax ||
		!slices.Equal(got.CipherSuites, want.CipherSuites) ||
		!reflect.DeepEqual(got.CompressionMethods, want.CompressionMethods) ||
		len(got.Extensions) != len(want.Extensions) {
		t.Fatal("desktop.NewClientHelloSpec() differs from the chrome.Desktop template")
	}
	types := func(exts []utls.TLSExtension) []string {
		names := make([]string, len(exts))
		for i, ext := range exts {
			names[i] = reflect.TypeOf(ext).String()
		}
		slices.Sort(names)
		return names
	}
	if !slices.Equal(types(got.Extensions), types(want.Extensions)) {
		t.Fatalf("handshake factory offers %v, chrome.Desktop has %v", types(got.Extensions), types(want.Extensions))
	}

	for i, hello := range ours {
		if hello.sni != theirs.sni || hello.sni != testPeerName {
			t.Errorf("hello %d: SNI %q, API client sends %q", i, hello.sni, theirs.sni)
		}
		if !slices.Equal(hello.ciphers, theirs.ciphers) {
			t.Errorf("hello %d: cipher suites %v, API client sends %v", i, hello.ciphers, theirs.ciphers)
		}
		// Same set of extensions, order excluded: it is permuted per
		// connection.
		ext, theirsExt := slices.Clone(hello.extensions), slices.Clone(theirs.extensions)
		slices.Sort(ext)
		slices.Sort(theirsExt)
		if !slices.Equal(ext, theirsExt) {
			t.Errorf("hello %d: extensions %v, API client sends %v", i, hello.extensions, theirs.extensions)
		}
		if slices.Contains(hello.extensions, 41) {
			t.Errorf("hello %d: offers a pre-shared key without a stored session", i)
		}
	}

	// Chrome permutes its extensions per connection, and so does the handshake.
	if reflect.DeepEqual(ours[0].extensions, ours[1].extensions) &&
		reflect.DeepEqual(ours[0].extensions, ours[2].extensions) {
		t.Errorf("three connections carried the same extension order %v; the shuffle is not applied", ours[0].extensions)
	}
}

type dialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func (f dialerFunc) Dial(network, address string) (net.Conn, error) {
	return f(context.Background(), network, address)
}
