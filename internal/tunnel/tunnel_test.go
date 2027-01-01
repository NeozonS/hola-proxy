package tunnel

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/NeozonS/hola-proxy/internal/core"
)

type dialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func (f dialerFunc) Dial(network, address string) (net.Conn, error) {
	return f(context.Background(), network, address)
}

func TestConnectRequestMatchesChrome(t *testing.T) {
	const ua = "Mozilla/5.0 (test) Chrome/1.2.3.4"

	got, err := ConnectRequest("example.com:443", ua, "Basic dXNlcjpwYXNz")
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

	got, err = ConnectRequest("[2001:db8::1]:8443", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if want := "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\nProxy-Connection: keep-alive\r\n\r\n"; string(got) != want {
		t.Fatalf("CONNECT request:\n%q\nwant:\n%q", got, want)
	}

	// Nothing that lands in a header line may break out of it.
	for name, tc := range map[string]struct {
		address, userAgent, authHeader string
	}{
		"address":       {"example.com:443\r\nX-Injected: 1", ua, ""},
		"user agent":    {"example.com:443", "bad\nagent", ""},
		"authorization": {"example.com:443", "", "Basic x\r\ny"},
	} {
		if _, err := ConnectRequest(tc.address, tc.userAgent, tc.authHeader); err == nil {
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
		auth := core.AuthProvider(func() string { return "Basic dXNlcjpwYXNz" })
		return NewProxyDialer(proxy, "", "UA/1.0", nil, auth, false, next), requests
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
	got, err := ConnectRequest("example.com:443", d.userAgent, d.auth())
	if err != nil {
		t.Fatal(err)
	}
	// The scheme is spelled the way core.BasicAuthHeader does it.
	want := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: keep-alive\r\nUser-Agent: UA/1.0\r\nProxy-Authorization: basic dXNlcjpwYXNz\r\n\r\n"
	if string(got) != want {
		t.Fatalf("CONNECT request:\n%q\nwant:\n%q", got, want)
	}
}
