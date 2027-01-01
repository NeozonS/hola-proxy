package hola

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// encodeFallbackConfig produces a raw fallback config in Hola's wire format:
// base64 (raw std) of the JSON, rotated so the last three bytes come first.
// updated is the config's updated_ts; the TTL is 8h like Hola's real configs.
func encodeFallbackConfig(t *testing.T, agents int, updated time.Time) []byte {
	t.Helper()
	list := make([]FallbackAgent, agents)
	for i := range list {
		list[i] = FallbackAgent{Name: fmt.Sprintf("zagent%d", i), IP: fmt.Sprintf("10.0.0.%d", i+1), Port: 22225}
	}
	js, err := json.Marshal(fallbackConfResponse{
		Agents:    list,
		UpdatedAt: updated.UnixMilli(),
		TTL:       int64((8 * time.Hour) / time.Millisecond),
	})
	if err != nil {
		t.Fatal(err)
	}
	b64 := []byte(base64.RawStdEncoding.EncodeToString(js))
	return append(b64[3:], b64[:3]...)
}

// fallbackConfigServer serves a raw config per path; unknown paths get a 404.
func fallbackConfigServer(t *testing.T, raw map[string][]byte) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := raw[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	t.Cleanup(ts.Close)
	return ts
}

// A stale mirror must not take the recovery mechanism down: whatever order the
// mirrors are tried in, the fresh config wins.
func TestFetchFallbackConfigSkipsStaleMirror(t *testing.T) {
	now := time.Now()
	ts := fallbackConfigServer(t, map[string][]byte{
		"/stale": encodeFallbackConfig(t, 10, now.Add(-30*24*time.Hour)),
		"/fresh": encodeFallbackConfig(t, 50, now.Add(-time.Hour)),
	})
	c := &Client{http: ts.Client()}
	for _, order := range [][]string{
		{ts.URL + "/stale", ts.URL + "/fresh"},
		{ts.URL + "/fresh", ts.URL + "/stale"},
	} {
		fbc, err := c.fetchFallbackConfigFrom(context.Background(), c.http, order)
		if err != nil {
			t.Fatalf("%v: %v", order, err)
		}
		if len(fbc.Agents) != 50 {
			t.Fatalf("%v: got %d agents, want 50 from the fresh mirror", order, len(fbc.Agents))
		}
	}
}

// When every mirror fails the error names each mirror and keeps the expiry
// sentinel inspectable.
func TestFetchFallbackConfigAllMirrorsFail(t *testing.T) {
	old := time.Now().Add(-30 * 24 * time.Hour)
	stale := encodeFallbackConfig(t, 10, old)
	ts := fallbackConfigServer(t, map[string][]byte{"/stale": stale})
	c := &Client{http: ts.Client()}
	urls := []string{ts.URL + "/stale", ts.URL + "/missing"}
	_, err := c.fetchFallbackConfigFrom(context.Background(), c.http, urls)
	if err == nil {
		t.Fatal("expected an error when every mirror fails")
	}
	if !errors.Is(err, errExpiredFallbackConfig) {
		t.Fatalf("err = %v, want wrapped errExpiredFallbackConfig", err)
	}
	for _, want := range []string{"/stale: fetched expired fallback config", "/missing:", "404"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to mention %q", err, want)
		}
	}
}
