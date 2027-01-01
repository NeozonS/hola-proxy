package main

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/NeozonS/hola-proxy/internal/core"
	"github.com/NeozonS/hola-proxy/internal/hola"
	applog "github.com/NeozonS/hola-proxy/internal/log"
)

// fetchCountries retrieves the list of countries Hola advertises, retrying
// with the fallback mechanism on failure.
func fetchCountries(client *hola.Client, try func(string, func() error) error, timeout time.Duration) (hola.CountryList, error) {
	var (
		countries hola.CountryList
		err       error
		lastErr   error
	)
	err = try("list VPN countries", func() error {
		txRes, txErr := client.EnsureTransaction(context.Background(), timeout, func(ctx context.Context, hc *http.Client) (bool, bool) {
			ctx1, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			var err error
			countries, err = client.Countries(ctx1, hc)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Transaction error: %v. Retrying with the fallback mechanism...\n", err)
				lastErr = err
				return false, false
			}
			return true, false
		})
		if txRes {
			return nil
		}
		// lastErr is the root cause; a fallback-mechanism failure (if any) is
		// secondary and must not mask it.
		if txErr != nil && lastErr != nil {
			return fmt.Errorf("bootstrap failed (fallback recovery also failed: %v), last error: %w", txErr, lastErr)
		}
		if lastErr != nil {
			return fmt.Errorf("all fallback proxies failed, last error: %w", lastErr)
		}
		return txErr
	})
	return countries, err
}

// printCountries prints `<code> - <name>` lines for every country Hola
// advertises, then returns a process exit code.
func printCountries(client *hola.Client, try func(string, func() error) error, timeout time.Duration) int {
	countries, err := fetchCountries(client, try, timeout)
	if err != nil {
		return 3
	}
	printCountryList(os.Stdout, countries)
	return 0
}

// printCountryList renders `<code> - <name>` lines to w.
func printCountryList(w io.Writer, countries hola.CountryList) {
	for _, code := range countries {
		fmt.Fprintf(w, "%v - %v\n", code, ISO3166[strings.ToUpper(code)])
	}
}

// lumProbePause spaces residential pool probes apart so enumerating the
// catalog doesn't turn into a zgettunnels burst that could trip a temporary
// rate-limit ban.
const lumProbePause = 500 * time.Millisecond

// printLumCountries probes every catalog country for a residential ("lum")
// pool and prints the codes that have one. Intentionally does not use the
// retry policy: this is a diagnostic, per-country failures are skipped
// inside, and an unbounded retry loop around a diagnostic is worse than a
// partial answer. Returns a process exit code.
func printLumCountries(client *hola.Client, logger *applog.CondLogger, timeout time.Duration) int {
	countries, err := client.LumCountries(context.Background(), logger, timeout, lumProbePause, hola.NewUserUUID())
	if err != nil {
		logger.Error("Unable to enumerate residential countries: %v", err)
		return 3
	}
	if len(countries) == 0 {
		logger.Error("No countries with residential (lum) pools found")
		return 3
	}
	fmt.Fprintln(os.Stdout, "Countries with residential (lum) proxies:")
	printCountryList(os.Stdout, countries)
	return 0
}

// unknownCountryError reports a -country value absent from Hola's catalog.
// It carries the catalog so the CLI can print the full named list right
// where the user can see it.
type unknownCountryError struct {
	Country   string
	Available hola.CountryList
}

func (e *unknownCountryError) Error() string {
	return fmt.Sprintf("country %q is not available in Hola (the full list is printed below)",
		e.Country)
}

// validateCountry rejects a -country value that is absent from Hola's catalog
// before the expensive bootstrap starts: otherwise zgettunnels would answer
// with an empty ip_list and startup would degenerate into an endless
// "empty response" retry loop. Hola lists lowercase codes; Countries() adds
// "gb" as an alias of "uk", so both spellings pass. A catalog fetch failure
// is only a warning — the check is advisory and bootstrap remains the source
// of truth.
func validateCountry(client *hola.Client, try func(string, func() error) error, logger *applog.CondLogger, country string, timeout time.Duration) error {
	countries, err := fetchCountries(client, try, timeout)
	if err != nil {
		logger.Warning("Unable to validate -country %q against Hola's catalog: %v", country, err)
		return nil
	}
	wanted := strings.ToLower(country)
	for _, code := range countries {
		if code == wanted {
			return nil
		}
	}
	return &unknownCountryError{Country: wanted, Available: countries}
}

// printProxies fetches a list of agents and prints them as CSV with the
// auth header that the caller would need to use them.
func printProxies(client *hola.Client, try func(string, func() error) error, logger *applog.CondLogger,
	country, proxyType string, limit uint, timeout, backoffInitial, backoffDeadline time.Duration,
) int {
	var (
		tunnels  *hola.ZGetTunnelsResponse
		userUUID string
		err      error
	)
	err = try("list proxies", func() error {
		for {
			// One identity per attempt, never per fallback agent: every fresh
			// UUID is a new "user registration" to Hola, and registration
			// bursts from one IP are the primary trigger for temporary bans.
			userUUID = hola.NewUserUUID()
			txRes, txErr := client.EnsureTransaction(context.Background(), timeout, func(ctx context.Context, hc *http.Client) (bool, bool) {
				tunnels, err = client.Tunnels(ctx, logger, country, proxyType, limit, timeout, backoffInitial, backoffDeadline, hc, userUUID)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Transaction error: %v. Retrying with the fallback mechanism...\n", err)
					// Neither a missing residential pool nor an unusable egress
					// (when another path is available) is fixed by another
					// fallback agent: stop the walk so the real cause surfaces
					// or the path is switched.
					return false, errors.Is(err, hola.NoLumPoolError) || (client.CanEscapeBan() && hola.IsExitFailure(err))
				}
				return true, false
			})
			if txRes {
				return nil
			}
			// A ban or a refused tunnel follows the egress: retry at once
			// through another path, with a fresh identity (free — one request
			// per attempt either way).
			if hola.IsExitFailure(err) && client.EscapeBan() {
				continue
			}
			if txErr != nil {
				return fmt.Errorf("bootstrap failed (fallback recovery also failed: %v), last error: %w", txErr, err)
			}
			return fmt.Errorf("all fallback proxies failed, last error: %w", err)
		}
	})
	if err != nil {
		// A catalog-valid country with no residential pool surfaces as
		// NoLumPoolError. Show which countries DO have residential proxies
		// instead of leaving the user guessing.
		if errors.Is(err, hola.NoLumPoolError) {
			fmt.Fprintln(os.Stderr, "")
			printLumCountries(client, logger, timeout)
		}
		return 3
	}
	wr := csv.NewWriter(os.Stdout)
	login := hola.TemplateLogin(userUUID)
	password := tunnels.AgentKey
	fmt.Println("Login:", login)
	fmt.Println("Password:", password)
	fmt.Println("Proxy-Authorization:", core.BasicAuthHeader(login, password))
	fmt.Println("")
	wr.Write([]string{"host", "ip_address", "direct", "peer", "hola", "trial", "trial_peer", "vendor"})
	for host, ip := range tunnels.IPList {
		if PROTOCOL_WHITELIST[tunnels.Protocol[host]] {
			wr.Write([]string{
				host,
				ip,
				strconv.FormatUint(uint64(tunnels.Port.Direct), 10),
				strconv.FormatUint(uint64(tunnels.Port.Peer), 10),
				strconv.FormatUint(uint64(tunnels.Port.Hola), 10),
				strconv.FormatUint(uint64(tunnels.Port.Trial), 10),
				strconv.FormatUint(uint64(tunnels.Port.TrialPeer), 10),
				tunnels.Vendor[host],
			})
		}
	}
	wr.Flush()
	return 0
}
