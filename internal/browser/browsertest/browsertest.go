// Package browsertest starts a throwaway Chrome for tests to attach to, and a
// server that turns scripted clients away.
package browsertest

import (
	"bufio"
	"context"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/nedlir/detour/internal/confirm"
)

const startTimeout = 60 * time.Second

// Start runs a Chrome with its own profile and returns its debugging endpoint.
// It skips the test when no Chrome is installed: detour is usable without one.
func Start(tb testing.TB) string {
	tb.Helper()

	path, err := confirm.FindChrome()
	if err != nil {
		tb.Skip("no chrome or chromium installed")
	}

	ctx, cancel := context.WithCancel(context.Background())

	cmd := exec.CommandContext(ctx, path, //nolint:gosec // G204: path is the installed browser.
		"--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--remote-debugging-port=0", "--user-data-dir="+tb.TempDir(), "about:blank")
	cmd.WaitDelay = startTimeout

	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		tb.Fatalf("chrome stderr: %v", err)
	}

	if err := cmd.Start(); err != nil {
		cancel()
		tb.Fatalf("starting chrome: %v", err)
	}

	tb.Cleanup(func() {
		cancel()

		_ = cmd.Wait()
	})

	found := make(chan string, 1)

	go func() {
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			if _, ws, ok := strings.Cut(scanner.Text(), "DevTools listening on "); ok {
				found <- strings.TrimSpace(ws)
			}
		}
	}()

	select {
	case ws := <-found:
		u, err := url.Parse(ws)
		if err != nil {
			tb.Fatalf("chrome endpoint %q: %v", ws, err)
		}

		return "http://" + u.Host
	case <-time.After(startTimeout):
		tb.Fatal("chrome did not start in time")

		return ""
	}
}

// BlockScripts answers the way an edge does to a client that is not a browser:
// with a block page. Anything a browser navigates to reaches next.
func BlockScripts(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-Fetch-Mode") != "navigate" {
			Block(w)

			return
		}

		next.ServeHTTP(w, r)
	})
}

// Block writes an Akamai block page.
func Block(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte("<H1>Access Denied</H1> Reference&#32;&#35;18&#46;5f1d2017"))
}
