package chrometls

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/NeozonS/hola-proxy/internal/testpki"
)

// A connection carried by an HTTP/1.1 client must not offer h2: the server
// would pick it and wait for HTTP/2 frames that never come.
func TestHTTP1OptionAdvertisesOnlyHTTP1(t *testing.T) {
	pki := testpki.New(t, testPeerName)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{pki.Leaf},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				conn.Read(make([]byte, 1))
			}(conn)
		}
	}()

	client := New()
	negotiated := func(http1 bool) string {
		t.Helper()
		conn, err := client.Handshake(context.Background(), dialTestPeer(t, ln.Addr().String()),
			Options{SNI: testPeerName, VerifyName: testPeerName, Roots: pki.Roots, HTTP1: http1})
		if err != nil {
			t.Fatalf("handshake (HTTP1=%v): %v", http1, err)
		}
		defer conn.Close()
		return conn.ConnectionState().NegotiatedProtocol
	}
	if got := negotiated(false); got != "h2" {
		t.Errorf("without HTTP1 negotiated %q, want h2: the browser's default offer", got)
	}
	if got := negotiated(true); got != "http/1.1" {
		t.Errorf("with HTTP1 negotiated %q, want http/1.1", got)
	}
}
