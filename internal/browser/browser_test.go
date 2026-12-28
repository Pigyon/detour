package browser_test

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/nedlir/detour/internal/browser"
	"github.com/nedlir/detour/internal/browser/browsertest"
	"github.com/nedlir/detour/internal/scope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testCanary = "canary.invalid"

func attach(t *testing.T, endpoint string, scopeLines ...string) *browser.Transport {
	t.Helper()

	guard, err := scope.Parse(scopeLines, testCanary)
	require.NoError(t, err)

	tr, err := browser.Attach(context.Background(), endpoint, guard)
	require.NoError(t, err)
	t.Cleanup(tr.Close)

	return tr
}

// answer is a response with its body already read.
type answer struct {
	status int
	header http.Header
	body   string
}

func get(t *testing.T, tr http.RoundTripper, target string, header http.Header) answer {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	require.NoError(t, err)

	maps.Copy(req.Header, header)

	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	return answer{status: resp.StatusCode, header: resp.Header, body: string(body)}
}

// tabs lists the pages open in the browser.
func tabs(t *testing.T, endpoint string) int {
	t.Helper()

	resp, err := http.Get(endpoint + "/json/list") //nolint:noctx // The test's own browser.
	require.NoError(t, err)

	defer func() { _ = resp.Body.Close() }()

	var pages []struct {
		Type string `json:"type"`
	}

	require.NoError(t, json.NewDecoder(resp.Body).Decode(&pages))

	n := 0

	for _, p := range pages {
		if p.Type == "page" {
			n++
		}
	}

	return n
}

// assertTabs waits for the browser to list n pages. It answers a close before
// the page is off the list.
func assertTabs(t *testing.T, endpoint string, n int) {
	t.Helper()

	assert.Eventually(t, func() bool { return tabs(t, endpoint) == n }, 10*time.Second, 100*time.Millisecond)
}

// TestTransport shares one browser between the cases, one after another.
// Starting one takes longer than all of them together.
//
//nolint:tparallel,paralleltest // The cases share a browser on purpose.
func TestTransport(t *testing.T) {
	t.Parallel()

	endpoint := browsertest.Start(t)

	tests := []struct {
		name string
		run  func(t *testing.T, endpoint string)
	}{
		{"a server that blocks scripts answers", testAnswersWhereScriptsAreBlocked},
		{"a redirect is read and not followed", testReadsRedirects},
		{"one request per probe and no script runs", testSendsOneRequest},
		{"headers are added and the session is the browser's", testHeadersAndSession},
		{"scope and destination are refused", testRefusesOutOfScope},
		{"a slow answer times out and the next request is clean", testRecoversFromATimeout},
		{"a refused connection is an error", testRefusedConnection},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { tt.run(t, endpoint) })
	}
}

func testAnswersWhereScriptsAreBlocked(t *testing.T, endpoint string) {
	t.Helper()

	srv := httptest.NewServer(browsertest.BlockScripts(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("welcome"))
	})))
	t.Cleanup(srv.Close)

	resp := get(t, http.DefaultTransport, srv.URL, nil)
	require.Equal(t, http.StatusForbidden, resp.status, "precondition: a script is blocked")

	resp = get(t, attach(t, endpoint), srv.URL, nil)
	assert.Equal(t, http.StatusOK, resp.status)
	assert.Equal(t, "welcome", resp.body)
}

func testReadsRedirects(t *testing.T, endpoint string) {
	t.Helper()

	var followed atomic.Int64

	// The odd ones are the interesting ones, so they have to arrive as they
	// were sent.
	locations := []string{
		"https://" + testCanary + "/x", "/next", `/\` + testCanary, `https:/\` + testCanary,
		"https://a.test@" + testCanary + "/", "javascript:alert(1)", "http://127.0.0.1:1/internal",
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/go" {
			followed.Add(1)

			return
		}

		w.Header()["Location"] = []string{r.URL.Query().Get("url")}
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	tr := attach(t, endpoint)

	for _, want := range locations {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/go", nil)
		require.NoError(t, err)

		q := req.URL.Query()
		q.Set("url", want)
		req.URL.RawQuery = q.Encode()

		resp := get(t, tr, req.URL.String(), nil)
		assert.Equal(t, http.StatusFound, resp.status)
		assert.Equal(t, want, resp.header.Get("Location"))
	}

	// One the browser cannot parse is not an answer. Calling it one would
	// turn a payload that confused the target into a miss.
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
		srv.URL+"/go?url="+url.QueryEscape(`https://a.test:443:\@@`+testCanary+"/"), nil)
	require.NoError(t, err)

	_, err = tr.RoundTrip(req) //nolint:bodyclose // There is no response.
	require.ErrorIs(t, err, browser.ErrUnusableRedirect)

	resp := get(t, tr, srv.URL+"/go?url=/after", nil)
	assert.Equal(t, "/after", resp.header.Get("Location"), "the tab still works")

	assert.Zero(t, followed.Load())
}

func testSendsOneRequest(t *testing.T, endpoint string) {
	t.Helper()

	var (
		mu    sync.Mutex
		paths []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()

		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")

		zw := gzip.NewWriter(w)
		_, _ = zw.Write([]byte(`<img src="/pixel"><script src="/app.js"></script><script>fetch("/beacon")</script>`))
		_ = zw.Close()
	}))
	t.Cleanup(srv.Close)

	tr := attach(t, endpoint)

	for range 3 {
		resp := get(t, tr, srv.URL+"/page#part", nil)
		assert.Contains(t, resp.body, `fetch("/beacon")`, "the body arrives decoded")
	}

	mu.Lock()
	defer mu.Unlock()

	assert.Equal(t, []string{"/page", "/page", "/page"}, paths)
}

func testHeadersAndSession(t *testing.T, endpoint string) {
	t.Helper()

	seen := make(chan http.Header, 2)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session=from-browser; Path=/")

		seen <- r.Header.Clone()
	}))
	t.Cleanup(srv.Close)

	tr := attach(t, endpoint)
	extra := http.Header{
		"X-Researcher":     {"someone"},
		"X-Forwarded-Host": {"other.test"},
		"User-Agent":       {"Tagged/1.0"},
		"Cookie":           {"session=from-detour"},
	}

	get(t, tr, srv.URL, extra)

	first := <-seen
	assert.Equal(t, "someone", first.Get("X-Researcher"))
	assert.Equal(t, "other.test", first.Get("X-Forwarded-Host"))
	assert.Equal(t, "Tagged/1.0", first.Get("User-Agent"))
	assert.Equal(t, "navigate", first.Get("Sec-Fetch-Mode"), "the browser's own headers stay")
	assert.Empty(t, first.Get("Cookie"))

	get(t, tr, srv.URL, extra)
	assert.Equal(t, "session=from-browser", (<-seen).Get("Cookie"))
}

func testRefusesOutOfScope(t *testing.T, endpoint string) {
	t.Helper()

	tr := attach(t, endpoint, "in-scope.test")

	for target, want := range map[string]error{
		"https://elsewhere.test/":      scope.ErrOutOfScope,
		"https://" + testCanary + "/x": scope.ErrCanary,
	} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
		require.NoError(t, err)

		_, err = tr.RoundTrip(req) //nolint:bodyclose // There is no response.
		require.ErrorIs(t, err, want)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://in-scope.test/", nil)
	require.NoError(t, err)

	_, err = tr.RoundTrip(req) //nolint:bodyclose // There is no response.
	require.ErrorContains(t, err, "only GET")
}

func testRecoversFromATimeout(t *testing.T, endpoint string) {
	t.Helper()

	release := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}

		_, _ = w.Write([]byte(r.URL.Path)) //nolint:gosec // G705: the test chose the path.
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	tr := attach(t, endpoint)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/slow", nil)
	require.NoError(t, err)

	_, err = tr.RoundTrip(req) //nolint:bodyclose // There is no response.
	require.ErrorIs(t, err, context.DeadlineExceeded)

	resp := get(t, tr, srv.URL+"/fast", nil)
	assert.Equal(t, "/fast", resp.body)
}

func testRefusedConnection(t *testing.T, endpoint string) {
	t.Helper()

	srv := httptest.NewServer(http.NotFoundHandler())
	target := srv.URL
	srv.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	require.NoError(t, err)

	_, err = attach(t, endpoint).RoundTrip(req) //nolint:bodyclose // There is no response.
	require.ErrorIs(t, err, syscall.ECONNREFUSED)
}

// TestCloseLeavesTheBrowserOpen is about the operator's own browser: only the
// tab detour opened may go, and a page they are on must survive.
func TestCloseLeavesTheBrowserOpen(t *testing.T) {
	t.Parallel()

	endpoint := browsertest.Start(t)
	before := tabs(t, endpoint)

	guard := scope.New(testCanary)
	tr, err := browser.Attach(context.Background(), endpoint, guard)
	require.NoError(t, err)
	assert.Equal(t, before+1, tabs(t, endpoint))

	tr.Close()
	assertTabs(t, endpoint, before)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1/", nil)
	require.NoError(t, err)

	_, err = tr.RoundTrip(req) //nolint:bodyclose // There is no response.
	require.ErrorIs(t, err, browser.ErrClosed)

	// A run that is stopped has to clean up the same way.
	ctx, cancel := context.WithCancel(context.Background())
	tr, err = browser.Attach(ctx, endpoint, guard)
	require.NoError(t, err)

	cancel()
	tr.Close()
	assertTabs(t, endpoint, before)
}

// TestSessionIsShared logs in the way the operator would, in another tab.
func TestSessionIsShared(t *testing.T) {
	t.Parallel()

	endpoint := browsertest.Start(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.Header().Set("Set-Cookie", "sid=1; Path=/; HttpOnly")

			return
		}

		if _, err := r.Cookie("sid"); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(srv.Close)

	tr := attach(t, endpoint)

	resp := get(t, tr, srv.URL+"/account", nil)
	require.Equal(t, http.StatusUnauthorized, resp.status)

	alloc, cancelAlloc := chromedp.NewRemoteAllocator(context.Background(), endpoint)
	defer cancelAlloc()

	tab, cancelTab := chromedp.NewContext(alloc)
	defer cancelTab()

	require.NoError(t, chromedp.Run(tab, chromedp.Navigate(srv.URL+"/login")))

	resp = get(t, tr, srv.URL+"/account", nil)
	assert.Equal(t, http.StatusOK, resp.status)
}

func TestAttachRefusesBadEndpoints(t *testing.T) {
	t.Parallel()

	notChrome := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(notChrome.Close)

	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()

	tests := []struct {
		name     string
		endpoint string
		expected string
	}{
		{"another machine", "http://192.0.2.1:9222", "must be on this machine"},
		{"a name that only starts like localhost", "http://localhost.example:9222", "must be on this machine"},
		{"no scheme", "127.0.0.1:9222", "endpoint"},
		{"nothing listening", gone.URL, "--remote-debugging-port=9222"},
		{"not chrome", notChrome.URL, "is not Chrome"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := browser.Attach(context.Background(), tt.endpoint, scope.New(testCanary))
			require.ErrorContains(t, err, tt.expected)
		})
	}
}
