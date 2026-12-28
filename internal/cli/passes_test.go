package cli_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	robotsPath = "/robots.txt"
	goPath     = "/go"
	urlParam   = "url"
)

// requestLog records the paths a target was asked for, in order.
type requestLog struct {
	mu    sync.Mutex
	paths []string
}

func (l *requestLog) add(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.paths = append(l.paths, r.URL.Path)
}

func (l *requestLog) count(path string) int {
	l.mu.Lock()
	defer l.mu.Unlock()

	n := 0

	for _, p := range l.paths {
		if p == path {
			n++
		}
	}

	return n
}

// pipelineRun runs the whole pipeline against srv with an open rate limit.
func pipelineRun(t *testing.T, target string, extra ...string) (stdout, stderr string) {
	t.Helper()

	args := []string{flagRate, "500", flagScopeFile, scopeFile(t, "127.0.0.1"), flagOut, t.TempDir()}

	return runCLI(t, append(append(args, extra...), target))
}

// TestPipelineAttacksBeforeItCrawls is the target that blocks a scanner for
// crawling. With the crawl first, every payload met the block page and an open
// redirect was reported as nothing found.
func TestPipelineAttacksBeforeItCrawls(t *testing.T) {
	t.Parallel()

	var blocking atomic.Bool

	log := &requestLog{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)

		if r.URL.Path == robotsPath {
			blocking.Store(true)
		}

		if blocking.Load() {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("<H1>Access Denied</H1> Reference&#32;&#35;18&#46;5f1d2017"))

			return
		}

		w.Header().Set("Location", r.URL.Query().Get(urlParam))
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	out, errOut := pipelineRun(t, srv.URL+goPath+"?url=/home")

	assert.Positive(t, log.count(robotsPath), "the crawl still runs")
	assert.Contains(t, out, `"technique_id"`, "the redirect was open until the crawl started")
	assert.NotContains(t, errOut, "\n0 findings\n")
}

// TestPipelineAttacksWhatTheCrawlFinds keeps the second half honest: an
// endpoint only a link reveals has to be attacked too, and the endpoint from
// the first pass must be neither lost nor reported twice.
func TestPipelineAttacksWhatTheCrawlFinds(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dest := r.URL.Query().Get(urlParam)

		switch {
		case r.URL.Path == goPath && dest == "/home":
			_, _ = w.Write([]byte(`<a href="/linked?url=/home">next</a>`))
		case (r.URL.Path == goPath || r.URL.Path == "/linked") && dest != "":
			w.Header().Set("Location", dest)
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	out, errOut := pipelineRun(t, srv.URL+goPath+"?url=/home")

	assert.Contains(t, out, srv.URL+"/linked?")
	assert.Contains(t, out, srv.URL+goPath+"?")
	assert.Contains(t, errOut, "verdict: "+strings.TrimPrefix(srv.URL, "http://")+" tested (2 of 2 urls attacked")

	lines := strings.Split(strings.TrimSpace(out), "\n")
	unique := map[string]struct{}{}

	for _, line := range lines {
		unique[line] = struct{}{}
	}

	assert.Len(t, unique, len(lines), "no finding is reported twice")
}

// TestPipelineRepeatsWithTrustedHosts covers what the old order got for free:
// a validator that only lets a name through that client code gives away. The
// name is learned after the first pass, so the first URL has to be tried again.
func TestPipelineRepeatsWithTrustedHosts(t *testing.T) {
	t.Parallel()

	const partner = "partner-site.example"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dest := r.URL.Query().Get(urlParam)

		switch {
		case r.URL.Path == "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`
const safeDomains = ["` + partner + `"];
function isTrusted(raw) {
  let u;
  try { u = new URL(raw, location.href) } catch (e) { return false }
  return safeDomains.some(d => u.hostname.endsWith(d));
}
function resume(params) {
  const backUrl = params.get("backUrl");
  const dest = isTrusted(backUrl) ? backUrl : "/account";
  location.href = dest;
}
resume(new URLSearchParams(location.search));
`))
		case r.URL.Path == goPath && strings.Contains(dest, partner):
			w.Header().Set("Location", dest)
			w.WriteHeader(http.StatusFound)
		case r.URL.Path == goPath:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<!doctype html><script src="/app.js"></script>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	out, _ := pipelineRun(t, srv.URL+goPath+"?url=/home", "--crawl=false")

	found := false

	for line := range strings.SplitSeq(out, "\n") {
		found = found || strings.Contains(line, `"probe_url"`) && strings.Contains(line, partner)
	}

	assert.True(t, found, "the archived url must be attacked again wearing the trusted name")
}

// TestPipelineStopsBeforeTheCrawl covers a budget the first pass uses up. The
// crawl must not start on time the operator did not give, and the run has to
// say that it is missing.
func TestPipelineStopsBeforeTheCrawl(t *testing.T) {
	t.Parallel()

	log := &requestLog{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		time.Sleep(60 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	_, errOut := pipelineRun(t, srv.URL+goPath+"?url=/home",
		"--concurrency", "1", "--budget-expand", "100ms,150ms")

	assert.Contains(t, errOut, "crawl: skipped")
	assert.Contains(t, errOut, "all 2 budget rounds used")
	assert.NotContains(t, errOut, " tested (1 of 1")
	assert.Zero(t, log.count(robotsPath))
}

// TestPassiveSendsNothingWithDeep proves --passive wins over the flags that
// touch the target.
func TestPassiveSendsNothingWithDeep(t *testing.T) {
	t.Parallel()

	var hits atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	pipelineRun(t, srv.URL+"/plain", "--passive", "--deep")

	assert.Zero(t, hits.Load())
}

// TestPipelineWritesTheFullSelection checks the artifacts describe the whole
// run and not only its first half.
func TestPipelineWritesTheFullSelection(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == goPath {
			_, _ = w.Write([]byte(`<a href="/linked?url=/home">next</a>`))
		}
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()

	pipelineRun(t, srv.URL+goPath+"?url=/home", flagOut, dir)

	raw, err := os.ReadFile(filepath.Join(dir, "selected.json")) //nolint:gosec // G304: dir is t.TempDir output.
	require.NoError(t, err)
	assert.Contains(t, string(raw), "/linked?url=")
	assert.Contains(t, string(raw), goPath+"?url=")
}
