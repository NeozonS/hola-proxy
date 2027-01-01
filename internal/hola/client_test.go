package hola

import (
	"testing"

	"github.com/NeozonS/hola-proxy/internal/surfclient"
)

// The UA is sent with the CONNECT requests to the fallback agents as well,
// so a client must never carry an empty one.
func TestNewClientPinsProfileUserAgent(t *testing.T) {
	if got := NewClient(Config{}).UserAgent(); got != surfclient.ChromeWindowsUA() {
		t.Fatalf("empty UserAgent was not filled from the profile: %q", got)
	}
	const custom = "Mozilla/5.0 (custom)"
	if got := NewClient(Config{UserAgent: custom}).UserAgent(); got != custom {
		t.Fatalf("custom User-Agent was not kept: %q", got)
	}
}
