package hola

import (
	"errors"
	"strings"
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
