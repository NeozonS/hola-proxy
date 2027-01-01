package hola

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/NeozonS/hola-proxy/internal/core"
)

func TestIsExitFailure(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unrelated", errors.New("dial tcp: connection refused"), false},
		{"temporary ban", fmt.Errorf("wrapped: %w", TemporaryBanError), true},
		{"permanent ban", fmt.Errorf("wrapped: %w", PermanentBanError), true},
		{
			// A SurfEasy node answering 500 to CONNECT, seen through an HTTP client.
			"upstream 500",
			fmt.Errorf(`Get "https://client.hola.org/": %w`, &core.UpstreamError{StatusCode: 500, Status: "500 Internal Server Error"}),
			true,
		},
		{
			// A Hola agent refusing the source country.
			"upstream 403",
			&core.UpstreamError{StatusCode: http.StatusForbidden, Status: "403 Forbidden source country"},
			true,
		},
		{"empty response", fmt.Errorf("%w: body", EmptyResponseError), false},
		{"no lum pool", fmt.Errorf("%w: %w", NoLumPoolError, EmptyResponseError), false},
	}
	for _, c := range cases {
		if got := IsExitFailure(c.err); got != c.want {
			t.Errorf("%s: IsExitFailure = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestIsBanError(t *testing.T) {
	if !IsBanError(fmt.Errorf("x: %w", TemporaryBanError)) || !IsBanError(PermanentBanError) {
		t.Error("ban sentinels not recognised")
	}
	if IsBanError(&core.UpstreamError{StatusCode: 403}) || IsBanError(nil) {
		t.Error("non-ban errors reported as bans")
	}
}
