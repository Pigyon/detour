package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/nedlir/detour/internal/attack"
	"github.com/nedlir/detour/internal/browser"
	"github.com/nedlir/detour/internal/client"
	"github.com/nedlir/detour/internal/config"
	"github.com/nedlir/detour/internal/payload"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const flagViaBrowser = "via-browser"

// Limits for a run through the operator's browser, unless they chose others. A
// person's browser does not send five requests a second for an hour.
const (
	browserRate        = 1.0
	browserMaxRequests = 100
)

// notWithBrowser are the options that cannot be combined with --via-browser,
// and why. Ignoring one quietly would send traffic the operator does not
// expect, or leave them believing a session is used that is not.
var notWithBrowser = []struct{ flag, reason string }{
	{"tls-impersonate", "the browser is a real one"},
	{"cookie", "the browser's own session is used, log in there"},
	{"cookies-file", "the browser's own session is used, log in there"},
	{"proxy", "set the proxy in the browser"},
	{"deep", "guessing parameters takes more requests than the browser is given"},
	{"headless", "it starts another browser, run detour confirm afterwards"},
	{"nuclei", "it sends requests of its own"},
}

func registerBrowserFlag(cmd *cobra.Command) {
	cmd.Flags().String(flagViaBrowser, "",
		"send every request through a Chrome you have open, using its session; takes its debugging address as "+
			"--via-browser=http://127.0.0.1:9222 (the default). Slow and capped on purpose: --rate 1, --max-requests 100")
	cmd.Flags().Lookup(flagViaBrowser).NoOptDefVal = browser.DefaultEndpoint
}

// applyBrowserMode checks and adjusts cfg for --via-browser.
func applyBrowserMode(cmd *cobra.Command, v *viper.Viper, cfg *config.Config) error {
	if cfg.ViaBrowser == "" {
		return nil
	}

	if cmd.Flags().Lookup(flagViaBrowser) == nil {
		slog.Warn("--via-browser has no effect on this command", "command", cmd.Name())

		cfg.ViaBrowser = ""

		return nil
	}

	for _, other := range notWithBrowser {
		if isChosen(cmd, v, other.flag) {
			return fmt.Errorf("--%s cannot be used with --%s: %s", other.flag, flagViaBrowser, other.reason)
		}
	}

	if !isChosen(cmd, v, "rate") {
		cfg.Rate = browserRate
	}

	if !isChosen(cmd, v, "max-requests") {
		cfg.MaxRequests = browserMaxRequests
	}

	// There is one tab, and a request waiting for it would spend its timeout.
	cfg.Concurrency = 1

	return nil
}

// isChosen reports whether the operator set an option themselves, by flag,
// environment or config file.
func isChosen(cmd *cobra.Command, v *viper.Viper, name string) bool {
	if cmd.Flags().Changed(name) || v.InConfig(name) {
		return true
	}

	env := config.EnvPrefix + "_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))

	return os.Getenv(env) != ""
}

// targetClient builds the client that talks to the target, through the
// operator's browser when they asked for that. release has to be called.
func targetClient(ctx context.Context, cfg config.Config) (c *client.Client, release func(), err error) {
	guard, err := guardFromConfig(cfg)
	if err != nil {
		return nil, nil, err
	}

	c, err = client.New(cfg, guard)
	if err != nil {
		return nil, nil, err
	}

	if cfg.ViaBrowser == "" {
		return c, func() {}, nil
	}

	tab, err := browser.Attach(ctx, strings.TrimSuffix(cfg.ViaBrowser, "/"), guard)
	if err != nil {
		return nil, nil, fmt.Errorf("--%s: %w", flagViaBrowser, err)
	}

	c.SetTransport(tab)

	return c, tab.Close, nil
}

// newEngine builds the attack engine the way the operator's options call for.
func newEngine(c *client.Client, cfg config.Config, keyword string) *attack.Engine {
	eng := attack.New(c, cfg.Destination(), keyword, cfg.Concurrency, nil)
	eng.SetAttackAuthWalls(cfg.AttackAuthWalls)
	eng.SetBackOff(cfg.ViaBrowser != "")

	// With a limit, not everything will be sent, so the order decides what a
	// host is tested for.
	if cfg.MaxRequests > 0 {
		eng.SetFirstPayloads(payload.Shortlist())
	}

	return eng
}
