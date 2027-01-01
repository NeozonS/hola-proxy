package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"testing"
	"time"

	"codeberg.org/enetx/surf/profiles/chrome"
	"codeberg.org/enetx/surf/profiles/chrome/desktop"
	utls "codeberg.org/enetx/utls"

	"github.com/NeozonS/hola-proxy/internal/core"
	"github.com/NeozonS/hola-proxy/internal/surfclient"
)

const testProxyName = "proxy.test"

type dialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func (f dialerFunc) Dial(network, address string) (net.Conn, error) {
	return f(context.Background(), network, address)
}

// isolateChromeTickets gives the test a private ticket store, since the
// process-wide one is keyed by peer address.
func isolateChromeTickets(t *testing.T) {
	t.Helper()
	old := chromeTickets
	chromeTickets = newChromeSessionCache()
	t.Cleanup(func() { chromeTickets = old })
}

func newTestPKI(t *testing.T, dnsName string) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hola-proxy test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	return roots, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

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

func TestHandshakeChromeHiddenSNIAndResumption(t *testing.T) {
	isolateChromeTickets(t)
	roots, cert := newTestPKI(t, testProxyName)
	addr, states := newTLSServer(t, cert)
	ctx := context.Background()

	// Full handshake with the server name kept out of the ClientHello.
	first, err := handshakeChrome(ctx, dialTestPeer(t, addr), "", testProxyName, roots)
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
	second, err := handshakeChrome(ctx, dialTestPeer(t, addr), "", testProxyName, roots)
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
	rejected, err := chromeClientHello(ctx, dialTestPeer(t, addr), "", testProxyName, x509.NewCertPool())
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

func TestHandshakeChromeVerificationAndVisibleSNI(t *testing.T) {
	isolateChromeTickets(t)
	roots, cert := newTestPKI(t, testProxyName)
	addr, states := newTLSServer(t, cert)

	other, _ := newTestPKI(t, testProxyName)
	// Wrong trust anchor on a full handshake.
	// The server never completes this handshake: the client aborts on the
	// certificate before it confirms the connection.
	if _, err := handshakeChrome(context.Background(), dialTestPeer(t, addr), "", testProxyName, other); err == nil {
		t.Fatal("handshake accepted a certificate from an unrelated CA")
	}

	// -hide-SNI=false: the server name is sent and the certificate matches it.
	conn, err := handshakeChrome(context.Background(), dialTestPeer(t, addr), testProxyName, testProxyName, roots)
	if err != nil {
		t.Fatalf("handshake with visible SNI: %v", err)
	}
	if st := <-states; st.ServerName != testProxyName {
		t.Fatalf("server saw SNI %q, want %q", st.ServerName, testProxyName)
	}
	conn.Close()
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

func TestTunnelClientHelloMatchesAPIProfile(t *testing.T) {
	isolateChromeTickets(t)
	addr, hellos := newCaptureServer(t)

	var tunneled []*clientHello
	for range 3 {
		// The capture server never answers, so the handshake itself fails.
		// The ClientHello is on the wire before that.
		conn, err := handshakeChrome(context.Background(), dialTestPeer(t, addr), testProxyName, testProxyName, x509.NewCertPool())
		if err == nil {
			conn.Close()
			t.Fatal("handshake unexpectedly succeeded against a server that never replies")
		}
		tunneled = append(tunneled, <-hellos)
	}

	// Ground truth: what the surf-backed API client sends to the same name.
	client := surfclient.New(surfclient.Options{
		Dialer:  dialerFunc(func(ctx context.Context, _, _ string) (net.Conn, error) { return net.Dial("tcp", addr) }),
		RootCAs: x509.NewCertPool(),
	})
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+testProxyName+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Do(req)
	api := <-hellos

	// The template of the tunnel is the template of the impersonated profile.
	template := chrome.Desktop.HelloSpec
	if template == nil {
		t.Fatal("chrome.Desktop carries no ClientHello template")
	}
	// The template is a set of extensions: the factory permutes their order
	// on every call, as Chrome does per connection.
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
		t.Fatalf("tunnel factory offers %v, chrome.Desktop has %v", types(got.Extensions), types(want.Extensions))
	}

	for i, hello := range tunneled {
		if hello.sni != api.sni || hello.sni != testProxyName {
			t.Errorf("tunnel hello %d: SNI %q, API client sends %q", i, hello.sni, api.sni)
		}
		if !slices.Equal(hello.ciphers, api.ciphers) {
			t.Errorf("tunnel hello %d: cipher suites %v, API client sends %v", i, hello.ciphers, api.ciphers)
		}
		// Same set, order excluded: it is permuted per connection.
		ext, apiExt := slices.Clone(hello.extensions), slices.Clone(api.extensions)
		slices.Sort(ext)
		slices.Sort(apiExt)
		if !slices.Equal(ext, apiExt) {
			t.Errorf("tunnel hello %d: extensions %v, API client sends %v", i, hello.extensions, api.extensions)
		}
		if slices.Contains(hello.extensions, 41) {
			t.Errorf("tunnel hello %d: offers a pre-shared key without a stored session", i)
		}
	}

	// Chrome permutes its extensions per connection, and so does the tunnel.
	if reflect.DeepEqual(tunneled[0].extensions, tunneled[1].extensions) &&
		reflect.DeepEqual(tunneled[0].extensions, tunneled[2].extensions) {
		t.Errorf("three connections carried the same extension order %v; the shuffle is not applied", tunneled[0].extensions)
	}
}

func TestConnectRequestMatchesChrome(t *testing.T) {
	const ua = "Mozilla/5.0 (test) Chrome/1.2.3.4"
	auth := core.AuthProvider(func() string { return "Basic dXNlcjpwYXNz" })

	full := NewProxyDialer("proxy:443", "", ua, nil, auth, false, nil)
	got, err := full.connectRequest("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	want := "CONNECT example.com:443 HTTP/1.1\r\n" +
		"Host: example.com:443\r\n" +
		"Proxy-Connection: keep-alive\r\n" +
		"User-Agent: " + ua + "\r\n" +
		"Proxy-Authorization: Basic dXNlcjpwYXNz\r\n" +
		"\r\n"
	if string(got) != want {
		t.Fatalf("CONNECT request:\n%q\nwant:\n%q", got, want)
	}

	bare := NewProxyDialer("proxy:443", "", "", nil, nil, false, nil)
	got, err = bare.connectRequest("[2001:db8::1]:8443")
	if err != nil {
		t.Fatal(err)
	}
	if want := "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\nProxy-Connection: keep-alive\r\n\r\n"; string(got) != want {
		t.Fatalf("CONNECT request:\n%q\nwant:\n%q", got, want)
	}

	// Nothing that lands in a header line may break out of it.
	for name, tc := range map[string]struct {
		dialer  *ProxyDialer
		address string
	}{
		"address":       {bare, "example.com:443\r\nX-Injected: 1"},
		"user agent":    {NewProxyDialer("proxy:443", "", "bad\nagent", nil, nil, false, nil), "example.com:443"},
		"authorization": {NewProxyDialer("proxy:443", "", "", nil, func() string { return "Basic x\r\ny" }, false, nil), "example.com:443"},
	} {
		if _, err := tc.dialer.connectRequest(tc.address); err == nil {
			t.Errorf("%s with a line break was accepted", name)
		}
	}
}

// readRequestHead reads a request up to the empty line that ends the headers.
func readRequestHead(r *bufio.Reader) (string, error) {
	var head string
	for {
		line, err := r.ReadString('\n')
		head += line
		if err != nil {
			return "", err
		}
		if line == "\r\n" {
			return head, nil
		}
	}
}

// newFakeProxy is a plaintext proxy that records the CONNECT request it
// receives and answers with a canned response.
func newFakeProxy(t *testing.T, response string) (addr string, requests chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	requests = make(chan string, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				head, err := readRequestHead(bufio.NewReader(conn))
				if err != nil {
					return
				}
				requests <- head
				io.WriteString(conn, response)
				if response == "HTTP/1.1 200 Connection Established\r\n\r\n" {
					io.Copy(conn, conn) // echo the tunnelled payload
				}
			}(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), requests
}

func TestProxyDialerTunnel(t *testing.T) {
	ctx := context.Background()
	dial := func(t *testing.T, response string) (*ProxyDialer, chan string) {
		t.Helper()
		proxy, requests := newFakeProxy(t, response)
		next := dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			return net.Dial(network, proxy)
		})
		return NewProxyDialer(proxy, "", "UA/1.0", nil, func() string { return "Basic dXNlcjpwYXNz" }, false, next), requests
	}

	t.Run("established", func(t *testing.T) {
		d, requests := dial(t, "HTTP/1.1 200 Connection Established\r\n\r\n")
		conn, err := d.DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if got, want := <-requests, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: keep-alive\r\nUser-Agent: UA/1.0\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"; got != want {
			t.Fatalf("proxy received:\n%q\nwant:\n%q", got, want)
		}
		// The connection is a clean tunnel from here on.
		if _, err := conn.Write([]byte("payload")); err != nil {
			t.Fatal(err)
		}
		echo := make([]byte, len("payload"))
		if _, err := io.ReadFull(conn, echo); err != nil || string(echo) != "payload" {
			t.Fatalf("tunnel echo %q, %v", echo, err)
		}
	})

	t.Run("upstream error", func(t *testing.T) {
		d, _ := dial(t, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		_, err := d.DialContext(ctx, "tcp", "example.com:443")
		var upstream *core.UpstreamError
		if !errors.As(err, &upstream) || upstream.StatusCode != http.StatusBadGateway {
			t.Fatalf("got %v, want a 502 UpstreamError", err)
		}
	})

	t.Run("blocked host", func(t *testing.T) {
		d, _ := dial(t, "HTTP/1.1 403 Forbidden\r\nX-Hola-Error: Forbidden Host\r\nContent-Length: 0\r\n\r\n")
		if _, err := d.DialContext(ctx, "tcp", "example.com:443"); !errors.Is(err, UpstreamBlockedError) {
			t.Fatalf("got %v, want UpstreamBlockedError", err)
		}
	})

	t.Run("injected target", func(t *testing.T) {
		d, requests := dial(t, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if _, err := d.DialContext(ctx, "tcp", "example.com:443\r\nX-Injected: 1"); err == nil {
			t.Fatal("a target with a line break was accepted")
		}
		select {
		case <-requests:
			t.Fatal("the proxy was contacted for an invalid target")
		default:
		}
	})
}

func TestProxyDialerFromURLCredentials(t *testing.T) {
	u, err := url.Parse("http://user:pass@127.0.0.1:3128")
	if err != nil {
		t.Fatal(err)
	}
	d, err := ProxyDialerFromURL(u, nil, "UA/1.0", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := d.connectRequest("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	// The scheme is spelled the way core.BasicAuthHeader does it.
	want := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: keep-alive\r\nUser-Agent: UA/1.0\r\nProxy-Authorization: basic dXNlcjpwYXNz\r\n\r\n"
	if string(got) != want {
		t.Fatalf("CONNECT request:\n%q\nwant:\n%q", got, want)
	}
}
