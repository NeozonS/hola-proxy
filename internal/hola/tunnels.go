package hola

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/google/uuid"

	"github.com/NeozonS/hola-proxy/internal/log"
)

// NewUserUUID generates a fresh random Hola user UUID (hex, no dashes).
// Callers should prefer reusing an existing UUID (see CachedCredentials):
// every new UUID is a new "user registration" from Hola's point of view.
func NewUserUUID() string {
	u := uuid.New()
	return hex.EncodeToString(u[:])
}

// Countries returns the list of country codes Hola advertises. The returned
// list is deduplicated and sorted; "uk" gets a "gb" alias appended for
// convenience.
func (c *Client) Countries(ctx context.Context, hc *http.Client) (CountryList, error) {
	return c.vpnCountries(ctx, hc)
}

// Tunnels performs the full bootstrap dance for a country/proxy_type combo:
//  1. POST background_init with the given user UUID to obtain a session_key
//  2. POST zgettunnels with exponential backoff until either it succeeds or
//     the deadline is hit
//
// The UUID is supplied by the caller so identities can be kept stable across
// restarts and rotations; use NewUserUUID to mint a fresh one. Ban responses
// are not retried here (the caller applies ban-aware pacing); everything else
// is retried with exponential backoff until backoffDeadline.
//
// Returns the tunnels response and the last error if the process failed.
func (c *Client) Tunnels(ctx context.Context, logger *log.CondLogger, country, proxyType string, limit uint, timeout, backoffInitial, backoffDeadline time.Duration, hc *http.Client, userUUID string) (*ZGetTunnelsResponse, error) {
	ctx1, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	initRes, err := c.backgroundInit(ctx1, hc, userUUID)
	if err != nil {
		return nil, err
	}

	var bo backoff.BackOff = &backoff.ExponentialBackOff{
		InitialInterval:     backoffInitial,
		RandomizationFactor: 0.5,
		Multiplier:          1.5,
		MaxInterval:         10 * time.Minute,
		MaxElapsedTime:      backoffDeadline,
		Stop:                backoff.Stop,
		Clock:               backoff.SystemClock,
	}
	bo = backoff.WithContext(bo, ctx)

	var res *ZGetTunnelsResponse
	var lastErr error
	err = backoff.RetryNotify(func() error {
		ctxIter, cancelIter := context.WithTimeout(ctx, timeout)
		defer cancelIter()
		var rerr error
		res, rerr = c.zgetTunnels(ctxIter, hc, userUUID, initRes.Key, country, proxyType, limit)
		lastErr = rerr
		if errors.Is(rerr, TemporaryBanError) || errors.Is(rerr, PermanentBanError) || errors.Is(rerr, NoLumPoolError) {
			// Hammering the API while banned only extends the ban; and a
			// missing residential pool won't appear by retrying. Bail out
			// immediately: bans let the caller pace with a cooldown, a lum
			// miss lets it offer the list of countries that do have pools.
			return backoff.Permanent(rerr)
		}
		return rerr
	}, bo, func(err error, dur time.Duration) {
		logger.Info("zgettunnels error: %v; will retry after %v", err, dur.Truncate(time.Millisecond))
	})
	if err != nil {
		logger.Error("All attempts failed: %v", err)
		return nil, err
	}
	_ = lastErr
	return res, nil
}

// LumCountries returns the country codes that have a Luminati residential
// ("lum") pool. Hola's catalog (Countries) advertises VPN locations only and
// there is no endpoint listing residential availability, so the pool of
// every catalog entry is probed with a single zgettunnels call: an empty
// ip_list means the country has no residential proxies. userUUID should be
// minted with NewUserUUID; one background_init is performed for the whole
// enumeration. Ban errors abort immediately; per-country transport errors
// are skipped (and logged when logger is non-nil). pause spaces the probes
// out so the enumeration doesn't turn into a zgettunnels burst.
func (c *Client) LumCountries(ctx context.Context, logger *log.CondLogger, timeout, pause time.Duration, userUUID string) (CountryList, error) {
	countries, err := c.Countries(ctx, c.http)
	if err != nil {
		return nil, fmt.Errorf("unable to fetch country catalog: %w", err)
	}

	ctx1, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	initRes, err := c.backgroundInit(ctx1, c.http, userUUID)
	if err != nil {
		return nil, err
	}

	if logger != nil {
		logger.Info("Probing %d countries for residential pools...", len(countries))
	}
	var out CountryList
	for i, cc := range countries {
		if i > 0 && pause > 0 {
			select {
			case <-time.After(pause):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		probeCtx, cancelProbe := context.WithTimeout(ctx, timeout)
		tunnels, err := c.zgetTunnels(probeCtx, c.http, userUUID, initRes.Key, cc, "lum", 1)
		cancelProbe()
		switch {
		case err == nil && tunnels != nil && len(tunnels.IPList) > 0:
			out = append(out, cc)
		case errors.Is(err, EmptyResponseError):
			// No residential pool in this country — expected, not an error.
		case errors.Is(err, TemporaryBanError) || errors.Is(err, PermanentBanError):
			return nil, err
		case err != nil:
			if logger != nil {
				logger.Warning("residential pool probe for %q failed: %v; skipping", cc, err)
			}
		}
	}
	if logger != nil {
		logger.Info("Residential pools found in %d of %d countries", len(out), len(countries))
	}
	return out, nil
}
