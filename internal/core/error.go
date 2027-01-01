package core

import "fmt"

// UpstreamError is returned by the proxy dialers (tunnel.ProxyDialer for Hola
// agents, opera/dialer.ProxyDialer for SurfEasy nodes) when the upstream proxy
// answers CONNECT with a non-200 status. The status is kept typed so callers
// can tell specific refusals apart — e.g. Hola's "403 Forbidden source
// country" or a SurfEasy node's 500 — even after the error travelled through
// an HTTP client.
type UpstreamError struct {
	StatusCode int
	Status     string
}

func (e *UpstreamError) Error() string {
	return fmt.Sprintf("bad response from upstream proxy server: %s", e.Status)
}
