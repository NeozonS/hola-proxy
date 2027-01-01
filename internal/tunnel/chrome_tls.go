package tunnel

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

// chromeTickets is the process-wide TLS session store for the proxies. It
// follows the Chromium SSLClientSessionCache policy the surf Chrome profile
// applies to its own proxy connections. uTLS keys the tickets by the peer
// address while the SNI is hidden, so different agents never share a session.
var chromeTickets = newChromeSessionCache()

func newChromeSessionCache() utls.ClientSessionCache {
	var policy tlscache.Builder
	chromecommon.ConfigureTCPSessionCache(&policy)
	cache, err := policy.Build().Result()
	if err != nil {
		// Only reachable if surf changes its Chrome policy into something
		// tlscache rejects; fall back to full handshakes, as before.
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

// handshakeChrome upgrades conn to TLS with the ClientHello of the Chrome
// build the surf profiles impersonate: same template, per-connection
// extension shuffle and ticket policy as the API client, so the tunnels and
// the API traffic look like one browser. sni is what goes into the handshake
// (empty hides the server name); the certificate is always verified against
// verifyName with roots.
func handshakeChrome(ctx context.Context, conn net.Conn, sni, verifyName string, roots *x509.CertPool) (*utls.UConn, error) {
	tlsConn, err := chromeClientHello(ctx, conn, sni, verifyName, roots)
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

// chromeClientHello is handshakeChrome without the cleanup: on a failed
// handshake it still hands back the connection, so its state can be
// inspected.
func chromeClientHello(ctx context.Context, conn net.Conn, sni, verifyName string, roots *x509.CertPool) (*utls.UConn, error) {
	// A fresh spec per connection, never the shared chrome.Desktop template:
	// the shuffle below is in place. uTLS already permutes the order inside
	// the factory; shuffling again is what surf does for every dial and keeps
	// the tunnel independent of how the factory builds the spec.
	spec := desktop.NewClientHelloSpec()
	spec.Extensions = utls.ShuffleChromeTLSExtensions(spec.Extensions)

	config := &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		OmitEmptyPsk:       true,
		VerifyConnection: func(cs utls.ConnectionState) error {
			// Runs for resumed sessions too, with the peer certificates
			// restored from the session.
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no peer certificate")
			}
			opts := x509.VerifyOptions{
				DNSName:       verifyName,
				Intermediates: x509.NewCertPool(),
				Roots:         roots,
			}
			for _, cert := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(cert)
			}
			_, err := cs.PeerCertificates[0].Verify(opts)
			return err
		},
	}
	if chromeTickets != nil {
		config.ClientSessionCache = chromeTickets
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
