// Package chrometls performs TLS handshakes with the ClientHello of the
// Chrome build the surf profiles impersonate: the same template, the
// per-connection extension shuffle and Chromium's session ticket policy as
// surf's own connections. Whatever goes through it — proxy tunnels, API
// clients on top of a handshaked connection — looks like the same browser
// as the surf-backed HTTP clients of this program.
package chrometls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"

	"codeberg.org/enetx/surf/pkg/tlscache"
	chromecommon "codeberg.org/enetx/surf/profiles/chrome/common"
	"codeberg.org/enetx/surf/profiles/chrome/desktop"
	utls "codeberg.org/enetx/utls"
)

// Default is the process-wide client. Its ticket store is shared by every
// handshake of the program, like the session cache of one browser profile.
var Default = New()

// Client performs Chrome handshakes against one ticket store. A Client is
// safe for concurrent use.
type Client struct {
	// tickets follows the Chromium SSLClientSessionCache policy the surf
	// Chrome profile applies to its own proxy connections. uTLS keys the
	// tickets by the peer address while the SNI is hidden, so different
	// peers never share a session.
	tickets utls.ClientSessionCache
}

// New returns a Client with its own ticket store.
func New() *Client {
	return &Client{tickets: newSessionCache()}
}

func newSessionCache() utls.ClientSessionCache {
	var policy tlscache.Builder
	chromecommon.ConfigureTCPSessionCache(&policy)
	cache, err := policy.Build().Result()
	if err != nil {
		// Only reachable if surf changes its Chrome policy into something
		// tlscache rejects; fall back to full handshakes every time.
		return nil
	}
	return utlsSessionCache{cache: cache}
}

// utlsSessionCache adapts tlscache.Cache, which speaks crypto/tls session
// states, to the uTLS interface. surf does the same conversion for its
// proxy connections; a state that fails to convert is a cache miss.
type utlsSessionCache struct {
	cache tls.ClientSessionCache
}

func (c utlsSessionCache) Get(key string) (*utls.ClientSessionState, bool) {
	state, ok := c.cache.Get(key)
	if !ok || state == nil {
		return nil, false
	}
	ticket, session, err := state.ResumptionState()
	if err != nil {
		return nil, false
	}
	data, err := session.Bytes()
	if err != nil {
		return nil, false
	}
	converted, err := utls.ParseSessionState(data)
	if err != nil {
		return nil, false
	}
	resumed, err := utls.NewResumptionState(ticket, converted)
	return resumed, err == nil
}

func (c utlsSessionCache) Put(key string, state *utls.ClientSessionState) {
	if state == nil {
		c.cache.Put(key, nil)
		return
	}
	ticket, session, err := state.ResumptionState()
	if err != nil {
		return
	}
	data, err := session.Bytes()
	if err != nil {
		return
	}
	converted, err := tls.ParseSessionState(data)
	if err != nil {
		return
	}
	resumed, err := tls.NewResumptionState(ticket, converted)
	if err != nil {
		return
	}
	c.cache.Put(key, resumed)
}

// Options describes one handshake.
type Options struct {
	// SNI is sent in the ClientHello. Empty keeps the server name out of
	// the handshake.
	SNI string
	// VerifyName is what the peer certificate must be valid for. It is
	// checked also when SNI is empty.
	VerifyName string
	// Roots verifies the peer certificate. Nil means the system roots.
	Roots *x509.CertPool
	// InsecureSkipVerify turns certificate verification off. Only for peers
	// that present no verifiable certificate in the SNI-less mode.
	InsecureSkipVerify bool
	// TuneVerify, if set, adjusts the verification of the peer chain —
	// to supply an intermediate the server leaves out, for instance.
	TuneVerify func(opts *x509.VerifyOptions, chain []*x509.Certificate)
	// HTTP1 advertises only http/1.1 and leaves out the application settings,
	// for a connection carried by an HTTP/1.1 client. Offering h2 and then
	// speaking HTTP/1.1 is something a browser never does.
	HTTP1 bool
}

// Handshake upgrades conn to TLS. On failure the connection is closed.
func (c *Client) Handshake(ctx context.Context, conn net.Conn, opts Options) (*utls.UConn, error) {
	tlsConn, err := c.handshake(ctx, conn, opts)
	if err != nil {
		if tlsConn != nil {
			tlsConn.Close()
		} else {
			conn.Close()
		}
		return nil, err
	}
	return tlsConn, nil
}

// handshake is Handshake without the cleanup: on a failed handshake it still
// hands back the connection, so its state can be inspected.
func (c *Client) handshake(ctx context.Context, conn net.Conn, opts Options) (*utls.UConn, error) {
	// A fresh spec per connection, never the shared chrome.Desktop template:
	// the shuffle below is in place. uTLS already permutes the order inside
	// the factory; shuffling again is what surf does for every dial and keeps
	// this handshake independent of how the factory builds the spec.
	spec := desktop.NewClientHelloSpec()
	spec.Extensions = utls.ShuffleChromeTLSExtensions(spec.Extensions)
	if opts.HTTP1 {
		forceHTTP1(&spec)
	}

	config := &utls.Config{
		ServerName:         opts.SNI,
		InsecureSkipVerify: true,
		OmitEmptyPsk:       true,
	}
	if !opts.InsecureSkipVerify {
		config.VerifyConnection = func(cs utls.ConnectionState) error {
			// Runs for resumed sessions too, with the peer certificates
			// restored from the session.
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no peer certificate")
			}
			verify := x509.VerifyOptions{
				DNSName:       opts.VerifyName,
				Intermediates: x509.NewCertPool(),
				Roots:         opts.Roots,
			}
			for _, cert := range cs.PeerCertificates[1:] {
				verify.Intermediates.AddCert(cert)
			}
			if opts.TuneVerify != nil {
				opts.TuneVerify(&verify, cs.PeerCertificates)
			}
			_, err := cs.PeerCertificates[0].Verify(verify)
			return err
		}
	}
	if c.tickets != nil {
		config.ClientSessionCache = c.tickets
		config.PreferSkipResumptionOnNilExtension = true
	} else {
		config.SessionTicketsDisabled = true
	}

	tlsConn := utls.UClient(conn, config, utls.HelloCustom)
	if err := tlsConn.ApplyPreset(&spec); err != nil {
		conn.Close()
		return nil, err
	}
	// Bind the extensions to this hello before uTLS looks up a cached
	// session, exactly as surf does.
	for _, ext := range tlsConn.Extensions {
		if binder, ok := ext.(interface{ BindClientHello(*utls.UConn) }); ok {
			binder.BindClientHello(tlsConn)
		}
	}
	return tlsConn, tlsConn.HandshakeContext(ctx)
}

// forceHTTP1 is what a browser does on a connection it will not use HTTP/2
// on: the same ClientHello with only http/1.1 in ALPN and without the
// application settings that announce h2. It mirrors surf's handling of
// HTTP/1.1-only connections.
func forceHTTP1(spec *utls.ClientHelloSpec) {
	// The spec is private to this handshake, so it is edited in place.
	kept := spec.Extensions[:0]
	alpnSeen := false
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
			continue
		case *utls.ALPNExtension:
			alpnSeen = true
			protos := e.AlpnProtocols[:0]
			for _, proto := range e.AlpnProtocols {
				if proto != "h2" && proto != "http/1.1" {
					protos = append(protos, proto)
				}
			}
			e.AlpnProtocols = append(protos, "http/1.1")
		}
		kept = append(kept, ext)
	}
	spec.Extensions = kept
	if !alpnSeen {
		spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}})
	}
}
