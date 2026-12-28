// Package browser sends requests through a Chrome the operator already has
// open, so a target sees the browser and the session it would see anyway.
//
// It is an http.RoundTripper. Everything above it (pacing, scope, block
// detection, the attack engine) works the same as over detour's own transport.
package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
	"github.com/nedlir/detour/internal/scope"
)

// DefaultEndpoint is where Chrome listens when it is started the way
// StartHint describes.
const DefaultEndpoint = "http://127.0.0.1:9222"

// StartHint tells the operator how to open a Chrome that can be attached to.
// Chrome ignores the port on its default profile, hence the separate one.
const StartHint = `start Chrome with: google-chrome (or chromium) --remote-debugging-port=9222 --user-data-dir="$HOME/detour-chrome"`

const (
	// attachTimeout bounds finding out whether a browser is there at all.
	attachTimeout = 15 * time.Second
	// closeTimeout bounds closing the tab.
	closeTimeout = 5 * time.Second
	// abandonWait is how long a navigation that is being given up on gets to
	// wind down, so it cannot spill into the next one.
	abandonWait = 2 * time.Second
	// maxVersionBytes bounds the browser's answer about itself.
	maxVersionBytes = 1 << 16
)

var (
	// ErrNotLoopback means the endpoint is on another machine. The debugging
	// port hands over every session in the browser to whoever can reach it, in
	// clear text, so detour does not use one across a network.
	ErrNotLoopback = errors.New("browser: the endpoint must be on this machine")
	// ErrClosed means the tab or the whole browser went away.
	ErrClosed error = settledError("browser: the tab was closed")
	// ErrUnusableRedirect means the target answered with a Location the browser
	// cannot parse. The browser goes nowhere and does not say what it was, so
	// this is neither a hit nor a miss, and worth a look with another client.
	ErrUnusableRedirect error = settledError("browser: the target sent a redirect the browser refuses to parse")

	errMethod error = settledError("browser: only GET can be sent as a navigation")
)

// settledError is a failure that sending the same request again cannot change.
type settledError string

func (e settledError) Error() string { return string(e) }

// Settled tells the client not to retry.
func (e settledError) Settled() bool { return true }

// Transport sends each request as a navigation in a tab of its own.
//
// The answer is read before the page is built and the navigation is then
// dropped. No script runs, no image loads, and a redirect is seen but never
// followed, so one request to the target is all a probe costs.
type Transport struct {
	guard  *scope.Guard
	tab    context.Context //nolint:containedctx // The tab is a context in chromedp's API and lives as long as the Transport.
	cancel context.CancelFunc
	// turn admits one navigation at a time. A channel, because waiting for it
	// has to end when the request's context does.
	turn chan struct{}
	nav  navigation
}

// Attach opens a tab in the Chrome listening at endpoint.
func Attach(ctx context.Context, endpoint string, guard *scope.Guard) (*Transport, error) {
	if guard == nil {
		return nil, errors.New("browser: nil scope guard")
	}

	if err := checkEndpoint(endpoint); err != nil {
		return nil, err
	}

	if err := probeEndpoint(ctx, endpoint); err != nil {
		return nil, err
	}

	// Detached from ctx: a run that is stopped still has to close its tab, and
	// it cannot do that over a connection that went down with it. Each request
	// is bounded by its own context.
	allocCtx, cancelAlloc := chromedp.NewRemoteAllocator(context.WithoutCancel(ctx), endpoint)
	tab, cancelTab := chromedp.NewContext(allocCtx,
		chromedp.WithLogf(debugf), chromedp.WithDebugf(debugf), chromedp.WithErrorf(debugf))

	t := &Transport{
		guard: guard,
		tab:   tab,
		cancel: func() {
			// Only the tab detour opened. The browser itself and the
			// operator's other tabs stay.
			closeTab(tab)
			cancelTab()
			cancelAlloc()
		},
		turn: make(chan struct{}, 1),
	}

	chromedp.ListenTarget(tab, t.onEvent)

	err := chromedp.Run(tab,
		network.Enable(),
		// A cached answer is not the target's, and neither is a service
		// worker's.
		network.SetCacheDisabled(true),
		network.SetBypassServiceWorker(true),
		fetch.Enable().WithPatterns([]*fetch.RequestPattern{
			{URLPattern: "*", RequestStage: fetch.RequestStageRequest},
			{URLPattern: "*", RequestStage: fetch.RequestStageResponse},
		}),
	)
	if err != nil {
		t.cancel()

		return nil, fmt.Errorf("opening a tab: %w", err)
	}

	return t, nil
}

// Close closes the tab detour opened. The browser stays open.
func (t *Transport) Close() {
	t.cancel()
}

func closeTab(tab context.Context) {
	opened := chromedp.FromContext(tab)
	if tab.Err() != nil || opened == nil || opened.Target == nil {
		return
	}

	ctx, cancel := context.WithTimeout(tab, closeTimeout)
	defer cancel()

	if err := target.CloseTarget(opened.Target.TargetID).Do(cdp.WithExecutor(ctx, opened.Browser)); err != nil {
		slog.Warn("could not close the tab detour opened", "reason", err)
	}
}

// RoundTrip sends req as a navigation and returns what the target answered.
//
// The browser's own cookies are used and any on req are dropped: two sessions
// mixed into one request are neither.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != "" && req.Method != http.MethodGet {
		return nil, fmt.Errorf("%s: %w", req.Method, errMethod)
	}

	if err := t.guard.Check(req.URL.Hostname()); err != nil {
		return nil, fmt.Errorf("browser: %w", err)
	}

	select {
	case t.turn <- struct{}{}:
		defer func() { <-t.turn }()
	case <-req.Context().Done():
		return nil, fmt.Errorf("waiting for the browser: %w", req.Context().Err())
	case <-t.tab.Done():
		return nil, ErrClosed
	}

	headers := req.Header.Clone()
	headers.Del("Cookie")

	ex := t.nav.begin(headers)
	defer t.nav.end()

	return t.navigate(req, ex)
}

func (t *Transport) navigate(req *http.Request, ex *exchange) (*http.Response, error) {
	// A fragment is never sent, and a URL that differs only there would not
	// make the browser send anything either.
	address := *req.URL
	address.Fragment, address.RawFragment = "", ""

	finished := make(chan error, 1)

	go func() {
		_, _, errorText, _, err := page.Navigate(address.String()).Do(t.executor())
		if err == nil && errorText != "" {
			err = errors.New(errorText)
		}

		finished <- err
	}()

	select {
	case got := <-ex.done:
		// The navigation is being dropped. The next one must not start until
		// the browser is through with this one.
		t.windDown(finished)

		return got.response(req)
	case err := <-finished:
		// The browser gave up. If it did so because the answer is in, the
		// answer was handed over first.
		select {
		case got := <-ex.done:
			return got.response(req)
		default:
		}

		return nil, navigationError(req, err)
	case <-req.Context().Done():
		_ = page.StopLoading().Do(t.executor())

		t.windDown(finished)

		return nil, fmt.Errorf("browser: %w", req.Context().Err())
	case <-t.tab.Done():
		return nil, ErrClosed
	}
}

func navigationError(req *http.Request, err error) error {
	switch {
	case err == nil:
		return errors.New("browser: navigation ended without an answer")
	case strings.Contains(err.Error(), "ERR_INVALID_REDIRECT"), strings.Contains(err.Error(), "ERR_UNSAFE_REDIRECT"):
		slog.Info("the target sent a redirect the browser refuses to parse, try it with another client", "url", req.URL)

		return ErrUnusableRedirect
	default:
		return fmt.Errorf("browser: navigation failed: %w", err)
	}
}

func (t *Transport) windDown(finished <-chan error) {
	timer := time.NewTimer(abandonWait)
	defer timer.Stop()

	select {
	case <-finished:
	case <-timer.C:
	case <-t.tab.Done():
	}
}

// executor binds a protocol call to detour's tab.
func (t *Transport) executor() context.Context {
	return cdp.WithExecutor(t.tab, chromedp.FromContext(t.tab).Target)
}

func checkEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("browser: parsing endpoint: %w", err)
	}

	if u.Scheme != "http" {
		return fmt.Errorf("browser: endpoint %q must look like %s", endpoint, DefaultEndpoint)
	}

	host := u.Hostname()
	if ip := net.ParseIP(host); host == "localhost" || ip != nil && ip.IsLoopback() {
		return nil
	}

	return fmt.Errorf("%s: %w", host, ErrNotLoopback)
}

// probeEndpoint asks the endpoint what it is, so that a browser that was not
// started right is reported as that and not as a protocol error.
func probeEndpoint(ctx context.Context, endpoint string) error {
	ctx, cancel := context.WithTimeout(ctx, attachTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/json/version", nil)
	if err != nil {
		return fmt.Errorf("browser: building request: %w", err)
	}

	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return fmt.Errorf("no Chrome is listening at %s (%s): %w", endpoint, StartHint, err)
	}

	defer func() { _ = resp.Body.Close() }()

	var version struct {
		Browser string `json:"Browser"`
	}

	err = json.NewDecoder(io.LimitReader(resp.Body, maxVersionBytes)).Decode(&version)
	if err != nil || version.Browser == "" {
		return fmt.Errorf("what listens at %s is not Chrome (%s)", endpoint, StartHint)
	}

	slog.Debug("attached to a browser", "endpoint", endpoint, "browser", version.Browser)

	return nil
}

func debugf(format string, args ...any) {
	slog.Debug(fmt.Sprintf(format, args...), "component", "browser")
}
