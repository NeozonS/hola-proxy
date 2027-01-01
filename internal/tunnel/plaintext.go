package tunnel

import (
	"context"
	"crypto/x509"
	"errors"
	"net"

	"github.com/NeozonS/hola-proxy/internal/core"
)

// PlaintextDialer wraps an existing TCP connection in a TLS session to a fixed
// address. It does NOT perform a CONNECT handshake — it's used for the
// request-side transport in the proxy handler, where the CONNECT-equivalent
// happens at the HTTP layer (Proxy-Authorization header).
type PlaintextDialer struct {
	fixedAddress  string
	tlsServerName string
	next          core.ContextDialer
	caPool        *x509.CertPool
	hideSNI       bool
}

func NewPlaintextDialer(address, tlsServerName string, caPool *x509.CertPool, hideSNI bool, next core.ContextDialer) *PlaintextDialer {
	return &PlaintextDialer{
		fixedAddress:  address,
		tlsServerName: tlsServerName,
		next:          next,
		caPool:        caPool,
		hideSNI:       hideSNI,
	}
}

func (d *PlaintextDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, errors.New("bad network specified for DialContext: only tcp is supported")
	}

	conn, err := d.next.DialContext(ctx, "tcp", d.fixedAddress)
	if err != nil {
		return nil, err
	}

	if d.tlsServerName == "" {
		return conn, nil
	}

	sni := d.tlsServerName
	if d.hideSNI {
		sni = ""
	}
	return handshakeChrome(ctx, conn, sni, d.tlsServerName, d.caPool)
}

func (d *PlaintextDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}
