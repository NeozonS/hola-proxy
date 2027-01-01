package dialer

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	utls "codeberg.org/enetx/utls"

	"github.com/NeozonS/hola-proxy/internal/core"
	"github.com/NeozonS/hola-proxy/internal/surfclient"
	"github.com/NeozonS/hola-proxy/internal/testpki"
)

const (
	nodeName = "AMERICA0.sec-tunnel.com"
	nodeUser = "dev-123"
	nodePass = "pw-1"
)

type dialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func (f dialerFunc) Dial(network, address string) (net.Conn, error) {
	return f(context.Background(), network, address)
}

// newFakeNode is a TLS-terminated proxy node: it reports the server name it
// was asked for, records the CONNECT request and answers with response.
func newFakeNode(t *testing.T, cert tls.Certificate, response string) (addr string, snis chan string, requests chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	snis = make(chan string, 8)
	requests = make(chan string, 8)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			snis <- hello.ServerName
			return nil, nil
		},
	}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				raw.SetDeadline(time.Now().Add(10 * time.Second))
				conn := tls.Server(raw, cfg)
				if err := conn.Handshake(); err != nil {
					return
				}
				r := bufio.NewReader(conn)
				var head string
				for {
					line, err := r.ReadString('\n')
					head += line
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				requests <- head
				io.WriteString(conn, response)
				conn.Read(make([]byte, 1))
			}(raw)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), snis, requests
}

func TestProxyDialerLooksLikeTheBrowser(t *testing.T) {
	pki := testpki.New(t, nodeName)
	addr, snis, requests := newFakeNode(t, pki.Leaf, "HTTP/1.1 200 Connection Established\r\n\r\n")
	next := dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		return net.Dial(network, addr)
	})
	creds := func() (string, error) { return BasicAuthHeader(nodeUser, nodePass), nil }
	ua := func() (string, error) { return surfclient.OperaWindowsUA(), nil }
	newDialer := func(sni string) *ProxyDialer {
		return NewProxyDialer(WrapStringToCb(addr), WrapStringToCb(nodeName), WrapStringToCb(sni), creds, ua, false, pki.Roots, next)
	}
	ctx := context.Background()

	// A browser sends the node's server name; the certificate is verified
	// against it in both modes.
	for _, tc := range []struct{ name, sni string }{
		{"server name sent", nodeName},
		{"server name hidden", ""},
	} {
		conn, err := newDialer(tc.sni).DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		conn.Close()
		if got := <-snis; got != tc.sni {
			t.Errorf("%s: node saw server name %q, want %q", tc.name, got, tc.sni)
		}
		if got := <-requests; got != wantConnect() {
			t.Errorf("%s: node received:\n%q\nwant:\n%q", tc.name, got, wantConnect())
		}
	}

	// Reconnecting to the node resumes the TLS session, as a browser's does.
	first, err := newDialer(nodeName).DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	<-snis
	<-requests
	second, err := newDialer(nodeName).DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if !second.(*utls.UConn).ConnectionState().DidResume {
		t.Error("second connection to the node did not resume the TLS session")
	}
	<-snis
	<-requests
}

func TestProxyDialerUpstreamError(t *testing.T) {
	pki := testpki.New(t, nodeName)
	addr, snis, requests := newFakeNode(t, pki.Leaf, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
	next := dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		return net.Dial(network, addr)
	})
	d := NewProxyDialer(WrapStringToCb(addr), WrapStringToCb(nodeName), WrapStringToCb(nodeName), nil, nil, false, pki.Roots, next)

	_, err := d.DialContext(context.Background(), "tcp", "example.com:443")
	var upstream *core.UpstreamError
	if !errors.As(err, &upstream) || upstream.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("got %v, want a 407 UpstreamError", err)
	}
	<-snis
	<-requests
}

func TestProxyDialerRejectsInjectedTarget(t *testing.T) {
	pki := testpki.New(t, nodeName)
	addr, _, requests := newFakeNode(t, pki.Leaf, "HTTP/1.1 200 Connection Established\r\n\r\n")
	dialed := false
	next := dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed = true
		return net.Dial(network, addr)
	})
	d := NewProxyDialer(WrapStringToCb(addr), WrapStringToCb(nodeName), WrapStringToCb(nodeName), nil, nil, false, pki.Roots, next)

	if _, err := d.DialContext(context.Background(), "tcp", "example.com:443\r\nX-Injected: 1"); err == nil {
		t.Fatal("a target with a line break was accepted")
	}
	if dialed {
		t.Fatal("the node was contacted for an invalid target")
	}
	select {
	case <-requests:
		t.Fatal("the node received a request for an invalid target")
	default:
	}
}

// wantConnect is the CONNECT request Chrome sends for the target, with
// Opera's UA and the node credentials, computed independently of the code
// under test.
func wantConnect() string {
	creds := base64.StdEncoding.EncodeToString([]byte(nodeUser + ":" + nodePass))
	return "CONNECT example.com:443 HTTP/1.1\r\n" +
		"Host: example.com:443\r\n" +
		"Proxy-Connection: keep-alive\r\n" +
		"User-Agent: " + surfclient.OperaWindowsUA() + "\r\n" +
		"Proxy-Authorization: Basic " + creds + "\r\n" +
		"\r\n"
}
