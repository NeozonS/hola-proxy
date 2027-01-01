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
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NeozonS/hola-proxy/internal/chrometls"
	"github.com/NeozonS/hola-proxy/internal/core"
	applog "github.com/NeozonS/hola-proxy/internal/log"
	"github.com/NeozonS/hola-proxy/internal/opera/dialer"
	"github.com/NeozonS/hola-proxy/internal/opera/seclient"
	"github.com/NeozonS/hola-proxy/internal/surfclient"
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
	// CAPool is used to verify SurfEasy's certificates. May be nil
	// (system roots).
	CAPool *x509.CertPool
	// HideSNI keeps the server name out of the TLS handshakes to SurfEasy's
	// API and exit nodes, for networks that filter by server name. The API
	// then answers with a self-signed certificate: its verification is
	// switched off and it is spoken to over Go's own HTTP stack instead of
	// the browser's. Off by default: a browser sends the server name.
	HideSNI bool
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
	client     *seclient.SEClient
	current    atomic.Pointer[dialer.ContextDialer]
	endpoint   atomic.Pointer[string]
	cancel     context.CancelFunc
	logger     *applog.CondLogger
	underlying core.ContextDialer
	caPool     *x509.CertPool
	timeout    time.Duration
	hideSNI    bool

	switchMux sync.Mutex
	// endpoints is the pool of nodes discovered so far — the configured geo
	// first, other geos appended by Switch once every node is banned — and
	// used is the subset tried since the last Reset. known dedupes addresses
	// (a node can be served for several geos); geosLoaded tracks the geos
	// already requested from the API.
	endpoints  []egressEndpoint
	used       map[string]bool
	known      map[string]bool
	geosLoaded map[string]bool
}

type egressEndpoint struct {
	addr string
	geo  string
	d    dialer.ContextDialer
}

// allGeos is the order in which Switch extends the pool once the configured
// geo has no unbanned node left.
var allGeos = []string{"EU", "AMERICA", "ASIA"}

// NewEgress performs the full SurfEasy bootstrap: register an anonymous
// account, register a device, discover endpoints for the requested geo and
// select one. On success a background goroutine periodically refreshes the
// login (credentials expire after a few hours); stop it with Close.
func NewEgress(opts Options) (*Egress, error) {
	if err := opts.fillDefaults(); err != nil {
		return nil, err
	}

	// The SurfEasy API is addressed by the browser Opera's network expects:
	// the impersonated Chrome engine reported as the Opera release built on
	// it, server name sent, certificate verified against CAPool.
	api := surfclient.NewOpera(surfclient.Options{
		Dialer:  opts.Underlying,
		RootCAs: opts.CAPool,
		Headers: map[string]string{"Accept": "application/json"},
	})
	var transport http.RoundTripper = api.Transport
	if opts.HideSNI {
		// Without the server name the API presents a self-signed
		// certificate for an internal host name: nothing to verify against.
		// Exit nodes present their regular certificate either way.
		transport = &http.Transport{
			DialContext: opts.Underlying.DialContext,
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := opts.Underlying.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return chrometls.Default.Handshake(ctx, conn, chrometls.Options{InsecureSkipVerify: true, HTTP1: true})
			},
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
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

	e := &Egress{
		client:     client,
		logger:     opts.Logger,
		underlying: opts.Underlying,
		caPool:     opts.CAPool,
		timeout:    opts.Timeout,
		hideSNI:    opts.HideSNI,
		known:      make(map[string]bool),
		geosLoaded: map[string]bool{opts.Country: true},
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

	e.addEndpoints(opts.Country, ips)

	var selected dialer.ContextDialer
	ss, err := selectionFunc(opts)
	if err != nil {
		return nil, err
	}
	err = opts.Retry("opera endpoint selection", func() error {
		selCtx, selCl := context.WithTimeout(context.Background(), selectionTimeout)
		defer selCl()
		for {
			res, serr := ss(selCtx, e.dialers())
			if serr == nil {
				selected = res
				return nil
			}
			// No node passed the probe (e.g. every SurfEasy node of the geo
			// answered 500): widen the pool with another geo before the
			// attempt is given up.
			e.switchMux.Lock()
			expanded := e.expandPoolLocked()
			e.switchMux.Unlock()
			if !expanded {
				return serr
			}
			e.logger.Warning("No SurfEasy endpoint passed the selection probe (%v); extended the pool, "+
				"retrying", serr)
		}
	})
	if err != nil {
		return nil, fmt.Errorf("opera: %w", err)
	}
	if selected == nil {
		return nil, errors.New("opera: endpoint selection returned no dialer")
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
	e.used = map[string]bool{addr: true}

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
		return dialer.NewFastestServerSelectionFunc(defaultTestURL, 0, func(d dialer.ContextDialer) *http.Client {
			// The probe leaves through an exit node: it must look like the
			// same browser as the traffic that follows it.
			return surfclient.NewOpera(surfclient.Options{Dialer: d, RootCAs: opts.CAPool})
		}), nil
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
	// current holds a pointer to an interface value: a stored pointer to a
	// nil interface (selection never produced a dialer) must be caught here,
	// otherwise the call below dereferences a nil interface and panics.
	if d == nil || *d == nil {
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

// addEndpoints appends the nodes of geo to the pool, skipping addresses already
// known (a node can be served for several geos). Called with switchMux held,
// or from NewEgress before the Egress is shared.
func (e *Egress) addEndpoints(geo string, ips []seclient.SEIPEntry) {
	for _, ip := range ips {
		addr := ip.NetAddr()
		if e.known[addr] {
			continue
		}
		e.known[addr] = true
		// The node's name is the SNI a browser would send and what its
		// certificate is verified against.
		nodeName := fmt.Sprintf("%s0.%s", geo, proxySuffix)
		sni := nodeName
		if e.hideSNI {
			sni = ""
		}
		e.endpoints = append(e.endpoints, egressEndpoint{
			addr: addr,
			geo:  geo,
			d: dialer.NewProxyDialer(
				dialer.WrapStringToCb(addr),
				dialer.WrapStringToCb(nodeName),
				dialer.WrapStringToCb(sni),
				func() (string, error) {
					return dialer.BasicAuthHeader(e.client.GetProxyCredentials()), nil
				},
				dialer.WrapStringToCb(surfclient.OperaWindowsUA()),
				true, // intermediateWorkaround: add cross-signed missing intermediate
				e.caPool,
				e.underlying,
			),
		})
	}
}

// dialers returns the dialers of every pooled node, in pool order.
func (e *Egress) dialers() []dialer.ContextDialer {
	ds := make([]dialer.ContextDialer, len(e.endpoints))
	for i, ep := range e.endpoints {
		ds[i] = ep.d
	}
	return ds
}

// pickUnusedLocked returns a random node not tried since the last Reset.
func (e *Egress) pickUnusedLocked() (egressEndpoint, bool) {
	var candidates []egressEndpoint
	for _, ep := range e.endpoints {
		if !e.used[ep.addr] {
			candidates = append(candidates, ep)
		}
	}
	if len(candidates) == 0 {
		return egressEndpoint{}, false
	}
	return candidates[rand.IntN(len(candidates))], true
}

// expandPoolLocked requests the nodes of the next geo not loaded yet from the
// SurfEasy API and adds them to the pool, reporting whether a geo was
// attempted (the caller re-checks for unused nodes). A geo whose discovery
// fails is not retried in this process: there are only three, and the loop in
// Switch must terminate.
func (e *Egress) expandPoolLocked() bool {
	if e.client == nil {
		return false
	}
	for _, geo := range allGeos {
		if e.geosLoaded[geo] {
			continue
		}
		e.geosLoaded[geo] = true
		ctx, cancel := context.WithTimeout(context.Background(), e.timeout)
		ips, err := e.client.Discover(ctx, fmt.Sprintf("%q,,", geo))
		cancel()
		if err != nil {
			e.logger.Error("Unable to discover SurfEasy endpoints of geo %s: %v", geo, err)
			return true
		}
		e.addEndpoints(geo, ips)
		e.logger.Info("Extended SurfEasy endpoint pool with geo %s (%d nodes)", geo, len(ips))
		return true
	}
	return false
}

// Switch moves the egress to another SurfEasy node, chosen at random, and
// reports whether it did. It is the remedy for Hola's temporary bans, which
// are keyed to the exit IP: neither a fresh user UUID nor another fallback
// agent lifts them, another exit does. Once every node of the configured geo
// has been tried, the pool is extended with the other geos (allGeos). Every
// node is tried at most once between calls to Reset, so a caller that retries
// on each ban is bounded by the pool size. It implements hola.BanEscape.
func (e *Egress) Switch() bool {
	e.switchMux.Lock()
	defer e.switchMux.Unlock()

	for {
		ep, ok := e.pickUnusedLocked()
		if !ok {
			e.logger.Warning("Every SurfEasy endpoint tried so far is banned by Hola; extending the pool with another geo")
			if !e.expandPoolLocked() {
				return false
			}
			continue
		}
		e.used[ep.addr] = true
		d := ep.d
		e.current.Store(&d)
		e.endpoint.Store(&ep.addr)
		e.logger.Info("Switched SurfEasy endpoint to %s (geo %s)", ep.addr, ep.geo)
		return true
	}
}

// Reset forgets which nodes were tried, so a later Switch may use them again —
// for instance after a ban cooldown, when the bans may have lifted. The node
// in use stays marked as tried; the pool keeps every geo it was extended with.
func (e *Egress) Reset() {
	e.switchMux.Lock()
	defer e.switchMux.Unlock()

	e.used = make(map[string]bool)
	if p := e.endpoint.Load(); p != nil {
		e.used[*p] = true
	}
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
