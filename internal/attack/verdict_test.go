package attack_test

import (
	"context"
	"net/http"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nedlir/detour/internal/attack"
	"github.com/nedlir/detour/internal/checkpoint"
	"github.com/nedlir/detour/internal/client"
	"github.com/nedlir/detour/internal/config"
	"github.com/nedlir/detour/internal/model"
	"github.com/nedlir/detour/internal/scope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const vendorAkamai = "akamai"

// akamaiBlock answers the way Akamai's edge does, character references included.
func akamaiBlock(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte("<H1>Access Denied</H1> Reference&#32;&#35;18&#46;5f1d2017"))
}

func answerOK(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

// onlyHost returns the single host a run reported on.
func onlyHost(t *testing.T, eng *attack.Engine) model.HostCoverage {
	t.Helper()

	hosts := eng.Coverage().Hosts
	require.Len(t, hosts, 1)

	return hosts[0]
}

// TestHostVerdict covers every way a host can end a run without findings. Only
// the first is a clean result, and all of them used to print "0 findings".
func TestHostVerdict(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		handler http.HandlerFunc
		verdict model.Verdict
		check   func(t *testing.T, h model.HostCoverage)
	}{
		{
			name:    "every probe answered",
			handler: answerOK,
			verdict: model.VerdictTested,
			check: func(t *testing.T, h model.HostCoverage) {
				t.Helper()
				assert.Equal(t, 1, h.URLsAttacked)
				assert.Equal(t, 1, h.Params)
				assert.Positive(t, h.ProbesAnswered)
			},
		},
		{
			name: "some probes refused",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != sourcePath {
					akamaiBlock(w)

					return
				}

				w.WriteHeader(http.StatusOK)
			},
			verdict: model.VerdictPartlyTested,
			check: func(t *testing.T, h model.HostCoverage) {
				t.Helper()
				assert.Positive(t, h.ProbesAnswered)
				assert.Positive(t, h.ProbesRefused)
			},
		},
		{
			name: "every probe refused",
			handler: func(w http.ResponseWriter, r *http.Request) {
				// The raw query, because a polluted one repeats the
				// parameter and its first value is the baseline's.
				if isBaseline(r) && r.URL.RawQuery == "url="+baselineValue {
					w.WriteHeader(http.StatusOK)

					return
				}

				akamaiBlock(w)
			},
			verdict: model.VerdictUntested,
			check: func(t *testing.T, h model.HostCoverage) {
				t.Helper()
				assert.Zero(t, h.ProbesAnswered)
				assert.Positive(t, h.ProbesRefused)
			},
		},
		{
			name:    "blocked from the first request",
			handler: func(w http.ResponseWriter, _ *http.Request) { akamaiBlock(w) },
			verdict: model.VerdictUntested,
			check: func(t *testing.T, h model.HostCoverage) {
				t.Helper()
				assert.Equal(t, 1, h.URLsBlocked)
				assert.Zero(t, h.URLsAttacked)
			},
		},
		{
			name:    "an unrecognized 403 on everything",
			handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
			verdict: model.VerdictUntested,
			check: func(t *testing.T, h model.HostCoverage) {
				t.Helper()
				assert.Positive(t, h.ProbesRefused)
			},
		},
		{
			name:    "login wall",
			handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) },
			verdict: model.VerdictUntested,
			check: func(t *testing.T, h model.HostCoverage) {
				t.Helper()
				assert.Equal(t, 1, h.URLsNeedSession)
			},
		},
		{
			name: "no answer",
			handler: func(http.ResponseWriter, *http.Request) {
				panic(http.ErrAbortHandler)
			},
			verdict: model.VerdictUntested,
			check: func(t *testing.T, h model.HostCoverage) {
				t.Helper()
				assert.Equal(t, 1, h.URLsUnanswered)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			eng, srv, _ := countingEngine(t, tt.handler)

			_, err := eng.Run(context.Background(), []string{srv.URL + "/go?url=" + baselineValue})
			require.NoError(t, err)

			host := onlyHost(t, eng)
			assert.Equal(t, tt.verdict, host.Verdict)
			assert.Equal(t, 1, host.URLs)
			tt.check(t, host)
		})
	}
}

// TestHostVerdictsAreSeparate proves one blocked host does not hide behind an
// open one, and that the one needing attention is listed first.
func TestHostVerdictsAreSeparate(t *testing.T) {
	t.Parallel()

	eng, open, _ := countingEngine(t, answerOK)
	_, blocked, _ := countingEngine(t, func(w http.ResponseWriter, _ *http.Request) { akamaiBlock(w) })

	_, err := eng.Run(context.Background(), []string{
		open.URL + "/go?url=" + baselineValue,
		blocked.URL + "/go?url=" + baselineValue,
	})
	require.NoError(t, err)

	hosts := eng.Coverage().Hosts
	require.Len(t, hosts, 2)
	assert.Equal(t, model.VerdictUntested, hosts[0].Verdict)
	assert.Contains(t, blocked.URL, hosts[0].Host)
	assert.Equal(t, model.VerdictTested, hosts[1].Verdict)
	assert.Contains(t, open.URL, hosts[1].Host)
}

// TestHostVerdictCountsUnreachedURLs covers a run that is stopped before it
// starts: the urls it never got to have to be reported, not left out.
func TestHostVerdictCountsUnreachedURLs(t *testing.T) {
	t.Parallel()

	eng, srv, hits := countingEngine(t, answerOK)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := eng.Run(ctx, []string{srv.URL + "/a?url=/", srv.URL + "/b?url=/"})
	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, hits.Load())

	host := onlyHost(t, eng)
	assert.Equal(t, model.VerdictUntested, host.Verdict)
	assert.Equal(t, 2, host.URLs)
	assert.Equal(t, 2, host.URLsUnfinished)
}

// TestHostVerdictLeavesOutOfScopeHostsOut keeps hosts the guard refuses from
// being listed as gaps: detour was never allowed to test them.
func TestHostVerdictLeavesOutOfScopeHostsOut(t *testing.T) {
	t.Parallel()

	guard, err := scope.Parse([]string{"in-scope.test"}, testCanary)
	require.NoError(t, err)

	cfg := config.Config{Canary: testCanary, Rate: 200, Concurrency: 2, Timeout: time.Second}
	c, err := client.New(cfg, guard)
	require.NoError(t, err)

	eng := attack.New(c, cfg.Canary, "", cfg.Concurrency, nil)

	_, err = eng.Run(context.Background(), []string{"https://elsewhere.test/go?url=/"})
	require.NoError(t, err)

	cov := eng.Coverage()
	assert.Empty(t, cov.Hosts)
	assert.Equal(t, 1, cov.Sources)
}

// TestHostVerdictOnResume runs the same source twice against one checkpoint. A
// finished host stays tested, although the second run sends almost nothing,
// and a host that only ever answered 403 stays untested.
func TestHostVerdictOnResume(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		status  int
		verdict model.Verdict
	}{
		{"tested host", http.StatusOK, model.VerdictTested},
		{"forbidden host", http.StatusForbidden, model.VerdictUntested},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			eng, srv, _ := countingEngine(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
			})

			store, err := checkpoint.Open(filepath.Join(t.TempDir(), "resume.ckpt"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			eng.SetCheckpoint(store)

			source := srv.URL + "/go?url=" + baselineValue

			for range 2 {
				_, err := eng.Run(context.Background(), []string{source})
				require.NoError(t, err)

				host := onlyHost(t, eng)
				assert.Equal(t, tt.verdict, host.Verdict)
				assert.Equal(t, 1, host.URLs)
			}
		})
	}
}

// TestCoverageDescribesTheLastRun covers a budget that is resumed in rounds: a
// probe refused in the first round and answered in the second is tested, and
// the source is counted once.
func TestCoverageDescribesTheLastRun(t *testing.T) {
	t.Parallel()

	var open atomic.Bool

	eng, srv, _ := countingEngine(t, func(w http.ResponseWriter, _ *http.Request) {
		if !open.Load() {
			akamaiBlock(w)

			return
		}

		w.WriteHeader(http.StatusOK)
	})

	source := srv.URL + "/go?url=" + baselineValue

	_, err := eng.Run(context.Background(), []string{source})
	require.NoError(t, err)
	assert.Equal(t, model.VerdictUntested, onlyHost(t, eng).Verdict)

	open.Store(true)

	_, err = eng.Run(context.Background(), []string{source})
	require.NoError(t, err)
	assert.Equal(t, model.VerdictTested, onlyHost(t, eng).Verdict)

	cov := eng.Coverage()
	assert.Equal(t, 1, cov.Sources)
	assert.Zero(t, cov.Blocked)
}

// TestHostVerdictCountsKeywordSources covers an injection mark, which skips
// the baseline and so used to be missing from coverage altogether.
func TestHostVerdictCountsKeywordSources(t *testing.T) {
	t.Parallel()

	eng, srv, _ := countingEngine(t, answerOK)

	_, err := eng.Run(context.Background(), []string{srv.URL + "/go?url=FUZZ"})
	require.NoError(t, err)

	host := onlyHost(t, eng)
	assert.Equal(t, model.VerdictTested, host.Verdict)
	assert.Equal(t, 1, host.URLsAttacked)
}

// TestHostVerdictMergesDefaultPorts keeps archived urls that spell out the
// default port on the same host as the ones that do not.
func TestHostVerdictMergesDefaultPorts(t *testing.T) {
	t.Parallel()

	eng, srv, _ := countingEngine(t, answerOK)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	parsed, err := url.Parse(srv.URL)
	require.NoError(t, err)

	_, err = eng.Run(ctx, []string{
		"http://app.test/a", "http://APP.test:80/b", "https://app.test:443/c", "http://app.test:8080/d",
		"http://" + parsed.Host + "/e",
	})
	require.ErrorIs(t, err, context.Canceled)

	urls := map[string]int{}
	for _, h := range eng.Coverage().Hosts {
		urls[h.Host] = h.URLs
	}

	assert.Equal(t, map[string]int{"app.test": 3, "app.test:8080": 1, parsed.Host: 1}, urls)
}

// TestCoverageMerge combines two passes over different urls: a host in both is
// one host, and its verdict is judged on the total.
func TestCoverageMerge(t *testing.T) {
	t.Parallel()

	first := attack.Coverage{
		Sources: 2, Reachable: 2, Params: 1, Blocked: 1, BlockedBy: map[string]int{vendorAkamai: 1},
		Hosts: []model.HostCoverage{
			{Host: "a.test", Verdict: model.VerdictTested, URLs: 1, URLsAttacked: 1, ProbesAnswered: 5},
			{Host: "b.test", Verdict: model.VerdictTested, URLs: 1, URLsAttacked: 1, ProbesAnswered: 5},
		},
	}
	second := attack.Coverage{
		Sources: 1, Blocked: 2, BlockedBy: map[string]int{vendorAkamai: 1, "f5": 1},
		Hosts: []model.HostCoverage{{Host: "b.test", Verdict: model.VerdictUntested, URLs: 1, URLsBlocked: 1}},
	}

	got := first.Merge(second)

	assert.Equal(t, 3, got.Sources)
	assert.Equal(t, 3, got.Blocked)
	assert.Equal(t, map[string]int{vendorAkamai: 2, "f5": 1}, got.BlockedBy)
	assert.Equal(t, map[string]int{vendorAkamai: 1}, first.BlockedBy, "the inputs are left alone")
	require.Len(t, got.Hosts, 2)
	assert.Equal(t, "b.test", got.Hosts[0].Host)
	assert.Equal(t, model.VerdictPartlyTested, got.Hosts[0].Verdict)
	assert.Equal(t, 2, got.Hosts[0].URLs)
	assert.Equal(t, model.VerdictTested, got.Hosts[1].Verdict)
}

func TestCoverageUnfinished(t *testing.T) {
	t.Parallel()

	cov := attack.Coverage{Hosts: []model.HostCoverage{
		{Host: "a.test", Verdict: model.VerdictTested, URLs: 2, URLsAttacked: 2, ProbesAnswered: 5},
	}}

	got := cov.Unfinished()

	assert.Equal(t, model.VerdictPartlyTested, got.Hosts[0].Verdict)
	assert.Equal(t, 2, got.Hosts[0].URLsUnfinished)
	assert.Equal(t, model.VerdictTested, cov.Hosts[0].Verdict, "the input is left alone")
}
