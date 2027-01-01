// Package surfclient produces *net/http.Client instances backed by
// codeberg.org/enetx/surf with Chrome browser impersonation enabled.
//
// Using surf gives a modern TLS JA3 fingerprint, HTTP/2 settings and
// browser-accurate header ordering — but the returned client is a standard
// net/http.Client, so consumers in this project keep using stdlib types.
//
// Every HTTP client of this program comes from here, so they all speak the
// same browser on the wire. The browser is whatever Chrome the installed
// surf profile impersonates; Opera requests report the Opera release that is
// built on exactly that Chrome.
package surfclient

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"strconv"
	"strings"

	enethttp "codeberg.org/enetx/http"
	"codeberg.org/enetx/surf"
	"codeberg.org/enetx/surf/header"
	"codeberg.org/enetx/surf/profiles"
	"codeberg.org/enetx/surf/profiles/chrome"
	chromecommon "codeberg.org/enetx/surf/profiles/chrome/common"

	"github.com/NeozonS/hola-proxy/internal/core"
)

// HolaExtOrigin is the Chrome Web Store origin of the official Hola
// extension. Background fetches from that extension send this as Origin.
const HolaExtOrigin = "chrome-extension://gkojfkhlekighikafcpjkiklfbnlmeio"

// ChromeWindowsUA is the User-Agent of the Windows Chrome profile that
// Impersonate().Windows().Chrome() applies (TLS / HTTP2 / sec-ch-ua stay in
// lockstep with this string). Do not replace it with a "latest Chrome" scrape:
// a newer UA on an older ClientHello is a bot tell.
func ChromeWindowsUA() string {
	return chrome.UserAgent.Get(profiles.Windows).UnwrapOrDefault().Std()
}

// ChromeProdVersion is the dotted Chrome version taken from ChromeWindowsUA,
// suitable as the Chrome Web Store `prodversion` query parameter. It is
// empty when the profile UA carries no Chrome version.
func ChromeProdVersion() string {
	ua := ChromeWindowsUA()
	_, rest, ok := strings.Cut(ua, "Chrome/")
	if !ok {
		return ""
	}
	ver, _, _ := strings.Cut(rest, " ")
	return ver
}

// ChromeMajor is the major version of the impersonated Chrome.
func ChromeMajor() string {
	major, _, _ := strings.Cut(ChromeProdVersion(), ".")
	return major
}

// operaByChromeMajor lists the Opera desktop stable releases by the Chromium
// major they are built on. Opera pins a stable cycle to one Chromium major,
// and only that pairing is consistent with the profile's ClientHello: when
// surf moves to a new Chrome, add the Opera release that shares it.
//
// https://blogs.opera.com/desktop/changelog-for-142
var operaByChromeMajor = map[string]string{
	"158": "141.0.6089.55",
	"159": "142.0.6098.63",
}

// OperaVersion returns the Opera desktop release that shares its engine with
// the impersonated Chrome. When the profile's Chromium major has no entry
// yet, the newest listed release is returned and ok is false: slightly old
// is the honest fallback, an invented version is not.
func OperaVersion() (version string, ok bool) {
	major := ChromeMajor()
	if version, ok = operaByChromeMajor[major]; ok {
		return version, true
	}
	newest, order := "", -1
	for chromeMajor, release := range operaByChromeMajor {
		if n, err := strconv.Atoi(chromeMajor); err == nil && n > order {
			newest, order = release, n
		}
	}
	return newest, false
}

// OperaWindowsUA is the User-Agent of that Opera release on Windows: the
// Chrome UA with Opera's product token appended, the way Opera reports
// itself.
func OperaWindowsUA() string {
	opera, _ := OperaVersion()
	major, _, _ := strings.Cut(opera, ".")
	return ChromeWindowsUA() + " OPR/" + major + ".0.0.0"
}

// OperaSecCHUA is the sec-ch-ua of that Opera release: the profile's brand
// list with the Chrome product exchanged for Opera's.
func OperaSecCHUA() string {
	opera, _ := OperaVersion()
	operaMajor, _, _ := strings.Cut(opera, ".")
	return strings.Replace(chromecommon.SecCHUA,
		`"Google Chrome";v="`+ChromeMajor()+`"`,
		`"Opera";v="`+operaMajor+`"`, 1)
}

// Options configures a surf-backed HTTP client.
type Options struct {
	Dialer    core.ContextDialer
	RootCAs   *x509.CertPool
	UserAgent string
	// ExtensionOrigin, if set, rewrites fetch metadata after impersonate so
	// the request looks like a Chrome extension service worker (Hola's real
	// client) rather than a page navigation.
	ExtensionOrigin string
	// Headers are sent instead of what the profile would generate for these
	// fields (Request.SetHeaders marks them as caller-owned).
	Headers map[string]string
	// NoNavigationHeaders drops the headers a browser only sends on a page
	// navigation: Referer, Upgrade-Insecure-Requests and Sec-Fetch-User.
	NoNavigationHeaders bool
	Session             bool
}

// New builds an *http.Client that uses surf under the hood.
//
// TLS JA3, HTTP/2 settings and header order come from Chrome-on-Windows.
// Certificate verification is enabled (SecureTLS).
func New(opts Options) *http.Client {
	builder := surf.NewClient().Builder()
	if opts.Session {
		builder = builder.Session()
	}
	builder = builder.Impersonate().Windows().Chrome().SecureTLS()
	if opts.UserAgent != "" {
		builder = builder.UserAgent(opts.UserAgent)
	}

	// Priority 0; JA wrapper uses math.MaxInt, so this runs first.
	builder = builder.With(func(c *surf.Client) error {
		if opts.Dialer != nil {
			if t, ok := c.GetTransport().(*enethttp.Transport); ok {
				t.DialContext = opts.Dialer.DialContext
			}
		}
		if opts.RootCAs != nil {
			cfg := c.GetTLSConfig()
			if cfg == nil {
				cfg = &tls.Config{}
			}
			cfg.RootCAs = opts.RootCAs
		}
		return nil
	})

	// The impersonation profile fills the missing headers before and after
	// the request middlewares and keeps ownership of what it generated, so
	// a value it owns (Sec-Fetch-Site for a trustworthy target, say) must be
	// replaced through Request.SetHeaders, which marks the field as
	// caller-owned; writing into Header directly is undone at the final
	// layout. Deletions of navigation-only headers stick as they are.
	headers := make(map[string]string, len(opts.Headers)+5)
	for k, v := range opts.Headers {
		headers[k] = v
	}
	noNavigation := opts.NoNavigationHeaders
	if opts.ExtensionOrigin != "" {
		headers["Origin"] = opts.ExtensionOrigin
		headers[header.SEC_FETCH_SITE] = "none"
		headers[header.SEC_FETCH_MODE] = "cors"
		headers[header.SEC_FETCH_DEST] = "empty"
		headers["Accept"] = "*/*"
		noNavigation = true
	}
	if len(headers) > 0 || noNavigation {
		builder = builder.With(func(req *surf.Request) error {
			if len(headers) > 0 {
				req.SetHeaders(headers)
			}
			if noNavigation {
				h := req.GetRequest().Header
				h.Del("Referer")
				h.Del("Upgrade-Insecure-Requests")
				h.Del(header.SEC_FETCH_USER)
			}
			return nil
		}, 100)
	}

	return builder.Build().Unwrap().Std()
}

// NewOpera builds the client the SurfEasy egress talks to Opera's network
// with: the engine of the impersonated Chrome — Opera is that Chromium, so
// TLS and HTTP/2 are the same — reported as the Opera release built on it.
// The UA and sec-ch-ua carry Opera's product instead of Chrome's, and the
// fetch metadata is that of a request the browser issues itself: no site,
// no Origin. opts supplements or overrides these headers.
func NewOpera(opts Options) *http.Client {
	merged := make(map[string]string, len(opts.Headers)+4)
	for k, v := range opts.Headers {
		merged[k] = v
	}
	merged[header.SEC_CH_UA] = OperaSecCHUA()
	merged[header.SEC_FETCH_SITE] = "none"
	merged[header.SEC_FETCH_MODE] = "cors"
	merged[header.SEC_FETCH_DEST] = "empty"
	opts.Headers = merged
	opts.UserAgent = OperaWindowsUA()
	opts.NoNavigationHeaders = true
	opts.ExtensionOrigin = ""
	return New(opts)
}
