// Ported from github.com/Snawoot/opera-proxy (MIT). See LICENSE in this directory.
// Reworked: the probing client is supplied by the caller, so the probe leaves
// through the exit node looking like the same browser as the traffic after it.
package dialer

import (
	"context"
	stderrors "errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
)

type ServerSelection int

const (
	_ = iota
	ServerSelectionFirst
	ServerSelectionRandom
	ServerSelectionFastest
)

func (ss ServerSelection) String() string {
	switch ss {
	case ServerSelectionFirst:
		return "first"
	case ServerSelectionRandom:
		return "random"
	case ServerSelectionFastest:
		return "fastest"
	default:
		return fmt.Sprintf("ServerSelection(%d)", int(ss))
	}
}

func ParseServerSelection(s string) (ServerSelection, error) {
	switch strings.ToLower(s) {
	case "first":
		return ServerSelectionFirst, nil
	case "random":
		return ServerSelectionRandom, nil
	case "fastest":
		return ServerSelectionFastest, nil
	}
	return 0, stderrors.New("unknown server selection strategy")
}

type SelectionFunc = func(ctx context.Context, dialers []ContextDialer) (ContextDialer, error)

func SelectFirst(_ context.Context, dialers []ContextDialer) (ContextDialer, error) {
	if len(dialers) == 0 {
		return nil, stderrors.New("empty dialers list")
	}
	return dialers[0], nil
}

func SelectRandom(_ context.Context, dialers []ContextDialer) (ContextDialer, error) {
	if len(dialers) == 0 {
		return nil, stderrors.New("empty dialers list")
	}
	return dialers[rand.IntN(len(dialers))], nil
}

func probeDialer(ctx context.Context, client *http.Client, url string, dlLimit int64) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("bad status code %d for URL %q", resp.StatusCode, url)
	}
	var rd io.Reader = resp.Body
	if dlLimit > 0 {
		rd = io.LimitReader(rd, dlLimit)
	}
	_, err = io.Copy(io.Discard, rd)
	return err
}

// NewFastestServerSelectionFunc probes every dialer in parallel by fetching
// url through it and returns the first to answer. newClient builds the HTTP
// client for one dialer; it is what the probe looks like to the URL's server.
func NewFastestServerSelectionFunc(url string, dlLimit int64, newClient func(ContextDialer) *http.Client) SelectionFunc {
	return func(ctx context.Context, dialers []ContextDialer) (ContextDialer, error) {
		var resErr error
		ctx, cl := context.WithCancel(ctx)
		defer cl()
		errors := make(chan error)
		success := make(chan ContextDialer)
		for _, dialer := range dialers {
			go func(dialer ContextDialer) {
				err := probeDialer(ctx, newClient(dialer), url, dlLimit)
				if err == nil {
					select {
					case success <- dialer:
					case <-ctx.Done():
					}
				} else {
					select {
					case errors <- err:
					case <-ctx.Done():
					}
				}
			}(dialer)
		}
		for _ = range dialers {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case d := <-success:
				return d, nil
			case err := <-errors:
				resErr = stderrors.Join(resErr, err)
			}
		}
		return nil, resErr
	}
}
