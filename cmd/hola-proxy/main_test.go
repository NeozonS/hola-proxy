package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/NeozonS/hola-proxy/internal/core"
	"github.com/NeozonS/hola-proxy/internal/hola"
)

// multiUnwrap mimics surf.ErrHTTP2Fallback: one error exposing both the
// HTTP/2 and HTTP/1.1 attempts through Unwrap() []error.
type multiUnwrap struct{ errs []error }

func (m multiUnwrap) Error() string { return "surf: all attempts failed" }
func (m multiUnwrap) Unwrap() []error {
	return m.errs
}

func TestGeoBlockHint(t *testing.T) {
	hint := "Hint: Hola refuses requests from this source country"
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unrelated", errors.New("dial tcp: connection refused"), false},
		{
			// API answered 403 itself.
			"api 403",
			fmt.Errorf("all fallback proxies failed, last error: %w", &hola.HTTPError{StatusCode: 403, Status: "403 Forbidden"}),
			true,
		},
		{
			// The 403 came from a fallback agent's CONNECT, wrapped by the
			// HTTP client and by surf's dual-attempt error like in production.
			"connect 403 through surf",
			&url.Error{Op: "Get", URL: "https://client.hola.org/x", Err: multiUnwrap{errs: []error{
				&core.UpstreamError{StatusCode: 403, Status: "403 Forbidden source country"},
				&core.UpstreamError{StatusCode: 403, Status: "403 Forbidden source country"},
			}}},
			true,
		},
		{
			"api 500",
			&hola.HTTPError{StatusCode: 500, Status: "500 Internal Server Error"},
			false,
		},
		{
			"connect 502",
			&core.UpstreamError{StatusCode: 502, Status: "502 Bad Gateway"},
			false,
		},
	}
	for _, c := range cases {
		got := geoBlockHint(c.err)
		if c.want {
			if !strings.Contains(got, hint) {
				t.Errorf("%s: geoBlockHint = %q, want it to contain %q", c.name, got, hint)
			}
			if !strings.Contains(got, "-opera") || !strings.Contains(got, "-proxy") {
				t.Errorf("%s: hint should mention both -opera and -proxy, got %q", c.name, got)
			}
			continue
		}
		if got != "" {
			t.Errorf("%s: geoBlockHint = %q, want empty", c.name, got)
		}
	}
}

func TestUpstreamErrorKeepsStatusTyped(t *testing.T) {
	var ue *core.UpstreamError
	err := fmt.Errorf("wrapped: %w", &core.UpstreamError{StatusCode: http.StatusForbidden, Status: "403 Forbidden source country"})
	if !errors.As(err, &ue) || ue.StatusCode != http.StatusForbidden {
		t.Fatalf("errors.As did not recover the status from %v", err)
	}
	if ue.Error() != "bad response from upstream proxy server: 403 Forbidden source country" {
		t.Fatalf("unexpected text %q", ue.Error())
	}
}
