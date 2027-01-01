package dialer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

type stubDialer struct{ name string }

func (d stubDialer) Dial(network, address string) (net.Conn, error) {
	return nil, errors.New("stub dialer does not connect")
}

func (d stubDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return nil, errors.New("stub dialer does not connect")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func failingClient() *http.Client {
	return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("node refuses")
	})}
}

// The selection probes every node with the client it is handed: the first
// node whose client completes the fetch wins, whatever the others do.
func TestFastestSelectionUsesGivenClient(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	t.Cleanup(ts.Close)
	working := &http.Client{}

	good := stubDialer{"good"}
	selection := NewFastestServerSelectionFunc(ts.URL, 0, func(d ContextDialer) *http.Client {
		if d == good {
			return working
		}
		return failingClient()
	})

	got, err := selection(context.Background(), []ContextDialer{stubDialer{"bad"}, good})
	if err != nil {
		t.Fatal(err)
	}
	if got != good {
		t.Fatalf("selected %v, want %v", got, good)
	}
}

func TestFastestSelectionReportsWhenEveryNodeFails(t *testing.T) {
	selection := NewFastestServerSelectionFunc("http://127.0.0.1:1/", 0, func(ContextDialer) *http.Client {
		return failingClient()
	})
	_, err := selection(context.Background(), []ContextDialer{stubDialer{"a"}, stubDialer{"b"}})
	if err == nil {
		t.Fatal("selection succeeded although every probe failed")
	}
	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) || len(joined.Unwrap()) != 2 {
		t.Fatalf("got %v, want an error joining both failed probes", err)
	}
}
