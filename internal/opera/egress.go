// Package opera embeds a minimal Opera VPN (SurfEasy) egress client.
//
// Only the connection-establishing core of github.com/Snawoot/opera-proxy
// (MIT) is ported here: the SurfEasy API client (anonymous registration,
// device registration, endpoint discovery) and the upstream TLS CONNECT
// dialer. There is no local listening proxy — hola-proxy uses Egress
// directly as its base ContextDialer, so all of its traffic (Hola API,
// fallback agents, zagent tunnels) egresses from the SurfEasy network.
// This bypasses Hola's source-country geo-blocks (e.g. RU/BY) because
// requests arrive from shared Opera VPN exit IPs.
package opera

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/NeozonS/hola-proxy/internal/core"
	applog "github.com/NeozonS/hola-proxy/internal/log"
	"github.com/NeozonS/hola-proxy/internal/opera/dialer"
	"github.com/NeozonS/hola-proxy/internal/opera/seclient"
)

const (
	// Public anonymous-account credentials of the SurfEasy API, as shipped
	// by the Opera browser client these calls emulate.
	defaultAPILogin  = "se0316"
	defaultAPISecret = "SILrMEPBmJuhomxWkfm3JalqHX2Eheg1YhlEZiMh8II"
	proxySuffix      = "sec-tunnel.com"
	defaultTestURL   = "https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js"
	defaultCountry   = "EU"
	defaultSelection = "fastest"
	selectionTimeout = 30 * time.Second
)

// Defaults for zero-valued Options fields.
const (
	DefaultRefresh      = 4 * time.Hour
	DefaultRefreshRetry = 5 * time.Second
)

// Options configures the embedded SurfEasy egress.
type Options struct {
	// Country is the SurfEasy geo to request endpoints from ("EU",
	// "AMERICA", "ASIA", ...). Empty means "EU".
	Country string
	// ServerSelection is the endpoint choice policy: "first", "random"
	// or "fastest". Empty means "fastest".
	ServerSelection string
	// Underlying is the dialer used to reach both the SurfEasy API and the
	// discovered upstream proxy endpoints. Typically the process base
	// dialer — plain net.Dialer, or wrapped by -proxy when that flag is set.
	Underlying core.ContextDialer
	// CAPool is used to verify upstream proxy certificates. May be nil
	// (system roots).
	CAPool *x509.CertPool
	// Logger receives OPERA-prefixed diagnostics. May be nil.
	Logger *applog.CondLogger
	// Timeout bounds every individual SurfEasy API call. Zero means 35s.
	Timeout time.Duration
	// Refresh / RefreshRetry control the background login refresh loop
	// (like opera-proxy's -refresh / -refresh-retry). Zero means 4h / 5s.
	Refresh      time.Duration
	RefreshRetry time.Duration
	// Retry runs each initialization step; typically the retryPolicy
	// closure from cmd/hola-proxy. Must not be nil.
	Retry func(name string, f func() error) error
}

func (o *Options) fillDefaults() error {
	if o.Country == "" {
		o.Country = defaultCountry
	}
	if o.ServerSelection == "" {
		o.ServerSelection = defaultSelection
	}
	if o.Underlying == nil {
		return errors.New("opera: underlying dialer is required")
	}
	if o.Timeout <= 0 {
		o.Timeout = 35 * time.Second
	}
	if o.Refresh <= 0 {
		o.Refresh = DefaultRefresh
	}
	if o.RefreshRetry <= 0 {
		o.RefreshRetry = DefaultRefreshRetry
	}
	if o.Retry == nil {
		return errors.New("opera: retry policy is required")
	}
	if o.Logger == nil {
		o.Logger = applog.NewCondLogger(stdlog.New(io.Discard, "OPERA   : ", stdlog.LstdFlags), 60)
	}
	return nil
}

// Egress dials TCP connections through the SurfEasy (Opera VPN) network.
// It implements core.ContextDialer, so it can serve as hola-proxy's base
// dialer. Credentials are re-read from the SEClient on every dial, which
// makes the background login refresh effective for all new connections.
type Egress struct {
	client   *seclient.SEClient
	current  atomic.Pointer[dialer.ContextDialer]
	endpoint atomic.Pointer[string]
	cancel   context.CancelFunc
}

// NewEgress performs the full SurfEasy bootstrap: register an anonymous
// account, register a device, discover endpoints for the requested geo and
// select one. On success a background goroutine periodically refreshes the
// login (credentials expire after a few hours); stop it with Close.
func NewEgress(opts Options) (*Egress, error) {
	if err := opts.fillDefaults(); err != nil {
		return nil, err
	}

	// The SurfEasy API is reached without SNI and presents a self-signed
	// certificate; the upstream proxy connection is where real certificate
	// verification happens (see dialer.ProxyDialer). Mirrors opera-proxy
	// main.go API transport setup.
	tlsConfig := &tls.Config{
		ServerName:         "",
		InsecureSkipVerify: true, //nolint:gosec // API speaks TLS without SNI/self-signed by design
	}
	transport := &http.Transport{
		DialContext: opts.Underlying.DialContext,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := opts.Underlying.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return tls.Client(conn, tlsConfig), nil
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	client, err := seclient.NewSEClient(defaultAPILogin, defaultAPISecret, transport)
	if err != nil {
		return nil, fmt.Errorf("opera: unable to construct SurfEasy client: %w", err)
	}

	apiCtx := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), opts.Timeout)
	}

	err = opts.Retry("opera anonymous registration", func() error {
		reqCtx, reqCl := apiCtx()
		defer reqCl()
		return client.AnonRegister(reqCtx)
	})
	if err != nil {
		return nil, fmt.Errorf("opera: %w", err)
	}

	err = opts.Retry("opera device registration", func() error {
		reqCtx, reqCl := apiCtx()
		defer reqCl()
		return client.RegisterDevice(reqCtx)
	})
	if err != nil {
		return nil, fmt.Errorf("opera: %w", err)
	}

	var ips []seclient.SEIPEntry
	err = opts.Retry("opera discover", func() error {
		reqCtx, reqCl := apiCtx()
		defer reqCl()
		res, derr := client.Discover(reqCtx, fmt.Sprintf("%q,,", opts.Country))
		if derr != nil {
			return derr
		}
		if len(res) == 0 {
			return errors.New("opera: empty endpoints list")
		}
		ips = res
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("opera: %w", err)
	}

	e := &Egress{client: client}

	endpointDialer := func(epAddr string) dialer.ContextDialer {
		return dialer.NewProxyDialer(
			dialer.WrapStringToCb(epAddr),
			dialer.WrapStringToCb(fmt.Sprintf("%s0.%s", opts.Country, proxySuffix)),
			dialer.WrapStringToCb(""),
			func() (string, error) {
				return dialer.BasicAuthHeader(client.GetProxyCredentials()), nil
			},
			true, // intermediateWorkaround: add cross-signed missing intermediate
			opts.CAPool,
			opts.Underlying,
		)
	}

	dialers := make([]dialer.ContextDialer, len(ips))
	for i, ep := range ips {
		dialers[i] = endpointDialer(ep.NetAddr())
	}

	var selected dialer.ContextDialer
	ss, err := selectionFunc(opts)
	if err != nil {
		return nil, err
	}
	err = opts.Retry("opera endpoint selection", func() error {
		selCtx, selCl := context.WithTimeout(context.Background(), selectionTimeout)
		defer selCl()
		res, serr := ss(selCtx, dialers)
		if serr != nil {
			return serr
		}
		selected = res
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("opera: %w", err)
	}

	addr := ""
	if addresser, ok := selected.(interface{ Address() (string, error) }); ok {
		if epAddr, aerr := addresser.Address(); aerr == nil {
			addr = epAddr
		}
	}
	e.endpoint.Store(&addr)
	opts.Logger.Info("Selected SurfEasy endpoint: %s (geo %s)", addr, opts.Country)

	e.current.Store(&selected)

	refreshCtx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	go runTicker(refreshCtx, opts.Refresh, opts.RefreshRetry, e.refreshLoop(opts.Logger, opts.Timeout))

	return e, nil
}

func selectionFunc(opts Options) (dialer.SelectionFunc, error) {
	switch opts.ServerSelection {
	case "first":
		return dialer.SelectFirst, nil
	case "random":
		return dialer.SelectRandom, nil
	case "fastest":
		return dialer.NewFastestServerSelectionFunc(
			defaultTestURL,
			0,
			&tls.Config{RootCAs: opts.CAPool},
		), nil
	default:
		return nil, fmt.Errorf("opera: unknown server selection policy %q (want first/random/fastest)", opts.ServerSelection)
	}
}

func (e *Egress) refreshLoop(logger *applog.CondLogger, timeout time.Duration) func(context.Context) error {
	return func(ctx context.Context) error {
		logger.Info("Refreshing SurfEasy login...")
		reqCtx, cl := context.WithTimeout(ctx, timeout)
		defer cl()
		if err := e.client.Login(reqCtx); err != nil {
			logger.Error("SurfEasy login refresh failed: %v", err)
			return err
		}
		logger.Info("SurfEasy login refreshed.")

		reqCtx, cl = context.WithTimeout(ctx, timeout)
		defer cl()
		if err := e.client.DeviceGeneratePassword(reqCtx); err != nil {
			logger.Error("SurfEasy device password refresh failed: %v", err)
			return err
		}
		logger.Info("SurfEasy device password refreshed.")
		return nil
	}
}

// DialContext dials network/address through the currently selected SurfEasy
// upstream proxy. Implements core.ContextDialer.
func (e *Egress) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := e.current.Load()
	if d == nil {
		return nil, errors.New("opera: egress is not initialized")
	}
	return (*d).DialContext(ctx, network, address)
}

// Dial implements core.Dialer.
func (e *Egress) Dial(network, address string) (net.Conn, error) {
	return e.DialContext(context.Background(), network, address)
}

// Endpoint returns the address of the selected upstream proxy.
func (e *Egress) Endpoint() string {
	if p := e.endpoint.Load(); p != nil {
		return *p
	}
	return ""
}

// Close stops the background login refresh loop. Established and new
// connections keep using the last known credentials.
func (e *Egress) Close() {
	if e.cancel != nil {
		e.cancel()
	}
}

// runTicker periodically calls cb: every interval on success, every
// retryInterval after a failed call. Ported from opera-proxy clock package.
func runTicker(ctx context.Context, interval, retryInterval time.Duration, cb func(context.Context) error) {
	var err error
	for {
		nextInterval := interval
		if err != nil {
			nextInterval = retryInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(nextInterval):
			err = cb(ctx)
		}
	}
}
