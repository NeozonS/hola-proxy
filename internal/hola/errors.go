package hola

import (
	"errors"
	"strings"

	"github.com/NeozonS/hola-proxy/internal/core"
)

var (
	// TemporaryBanError is returned by background_init when Hola declines a
	// UUID temporarily.
	TemporaryBanError = errors.New("temporary ban detected")
	// PermanentBanError is returned when the ban won't lift; the caller is
	// expected to give up rather than retry.
	PermanentBanError = errors.New("permanent ban detected")
	// EmptyResponseError is returned by zgettunnels when the agent list is
	// empty, which usually means the country code is wrong or quota exhausted.
	EmptyResponseError = errors.New("empty response")
	// NoLumPoolError is EmptyResponseError for a residential ("lum") pool
	// request: for a catalog-valid country this means the country has no
	// residential proxies at all. Retrying cannot fix that, so callers are
	// expected to short-circuit and offer the list of countries that do
	// have lum pools (Client.LumCountries). It always wraps
	// EmptyResponseError so generic empty-response handling keeps working.
	NoLumPoolError = errors.New("no residential pool in this country")
)

// IsBanError reports whether err is one of Hola's ban verdicts (temporary or
// permanent). Both follow the source IP rather than the user UUID.
func IsBanError(err error) bool {
	return errors.Is(err, TemporaryBanError) || errors.Is(err, PermanentBanError)
}

// IsExitFailure reports whether err means the egress path itself is unusable:
// a Hola ban verdict (keyed to the exit IP) or a CONNECT refusal by the
// upstream proxy — a SurfEasy node answering 500, a Hola agent refusing the
// source country. Another exit is the remedy for both; retrying the same path
// or walking the fallback agents through it is not.
func IsExitFailure(err error) bool {
	if IsBanError(err) {
		return true
	}
	var ue *core.UpstreamError
	return errors.As(err, &ue)
}

// TemplateLogin renders the basic-auth login string for a UUID. password is
// the AgentKey from ZGetTunnelsResponse.
func TemplateLogin(userUUID string) string {
	var b strings.Builder
	loginTemplate.Execute(&b, map[string]string{
		"uuid": userUUID,
		"prem": "0",
	})
	return b.String()
}
