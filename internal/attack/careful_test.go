package attack_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nedlir/detour/internal/attack"
	"github.com/nedlir/detour/internal/client"
	"github.com/nedlir/detour/internal/config"
	"github.com/nedlir/detour/internal/model"
	"github.com/nedlir/detour/internal/payload"
	"github.com/nedlir/detour/internal/scope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// carefulEngine is an engine set up the way a run through a browser is: one
// request at a time, a limit per host, and backing off when refused.
func carefulEngine(t *testing.T, limit int, handler http.HandlerFunc) (*attack.Engine, *httptest.Server, *atomic.Int64) {
	t.Helper()

	var hits atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)

	c, err := client.New(config.Config{Rate: 2000, Timeout: 5 * time.Second, MaxRequests: limit}, scope.New(testCanary))
	require.NoError(t, err)

	eng := attack.New(c, testCanary, "", 1, nil)
	eng.SetBackOff(true)
	eng.SetFirstPayloads(payload.Shortlist())

	return eng, srv, &hits
}

// TestFirstPayloadsReachEverySource is why the order exists. Source by source,
// the limit is gone before the second one, and the open redirect is missed.
func TestFirstPayloadsReachEverySource(t *testing.T) {
	t.Parallel()

	eng, srv, hits := carefulEngine(t, 40, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/last" {
			w.Header().Set("Location", r.URL.Query().Get("url"))
			w.WriteHeader(http.StatusFound)
		}
	})

	found, err := eng.Run(context.Background(), []string{
		srv.URL + "/one?url=/home", srv.URL + "/two?url=/home", srv.URL + "/last?url=/home",
	})
	require.NoError(t, err)

	assert.NotEmpty(t, found, "the last source must get its share")
	assert.LessOrEqual(t, hits.Load(), int64(40))

	host := onlyHost(t, eng)
	assert.Equal(t, model.VerdictPartlyTested, host.Verdict)
	assert.Positive(t, host.ProbesNotSent)
	assert.Equal(t, "the limit of 40 requests was reached", host.StoppedBy)
}

// TestRoundsSendWhatOnePassSends proves the order is all that changes: with
// nothing in the way, both send the same requests and find the same things.
func TestRoundsSendWhatOnePassSends(t *testing.T) {
	t.Parallel()

	run := func(inRounds bool) (requests, findings map[string]int, verdict model.Verdict) {
		var mu sync.Mutex

		requests, findings = map[string]int{}, map[string]int{}

		eng, srv, _ := countingEngine(t, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()

			requests[strings.ReplaceAll(r.RequestURI, r.Host, "HOST")]++
			mu.Unlock()

			if strings.HasPrefix(r.URL.Path, "/open") {
				w.Header()["Location"] = []string{r.URL.Query().Get("url")}
				w.WriteHeader(http.StatusFound)
			}
		})

		if inRounds {
			eng.SetFirstPayloads(payload.Shortlist())
		}

		found, err := eng.Run(context.Background(), []string{srv.URL + "/open?url=/a", srv.URL + "/shut?url=/a"})
		require.NoError(t, err)

		for _, f := range found {
			findings[f.TechniqueID+" "+strings.ReplaceAll(f.Payload, srv.Listener.Addr().String(), "HOST")]++
		}

		return requests, findings, onlyHost(t, eng).Verdict
	}

	wantRequests, wantFindings, wantVerdict := run(false)
	gotRequests, gotFindings, gotVerdict := run(true)

	require.NotEmpty(t, wantFindings)
	assert.Equal(t, wantRequests, gotRequests)
	assert.Equal(t, wantFindings, gotFindings)
	assert.Equal(t, wantVerdict, gotVerdict)
}

func TestBackOff(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		handler func(n int64, w http.ResponseWriter, r *http.Request)
		maxHits int64
		verdict model.Verdict
		stopped string
	}{
		{
			name:    "a block page on the first request is the last request",
			handler: func(_ int64, w http.ResponseWriter, _ *http.Request) { akamaiBlock(w) },
			maxHits: 1,
			verdict: model.VerdictUntested,
			stopped: "it answered with a block page (akamai)",
		},
		{
			name: "three refusals in a row",
			handler: func(n int64, w http.ResponseWriter, _ *http.Request) {
				if n > 5 {
					akamaiBlock(w)
				}
			},
			maxHits: 8,
			verdict: model.VerdictPartlyTested,
			stopped: "it refused 3 payloads in a row (akamai)",
		},
		{
			name: "one payload refused now and then is not a reason to stop",
			handler: func(n int64, w http.ResponseWriter, r *http.Request) {
				if n%3 == 0 && r.URL.RawQuery != "url=/home" {
					akamaiBlock(w)
				}
			},
			maxHits: 1000,
			verdict: model.VerdictPartlyTested,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var n atomic.Int64

			eng, srv, hits := carefulEngine(t, 0, func(w http.ResponseWriter, r *http.Request) {
				tt.handler(n.Add(1), w, r)
			})

			_, err := eng.Run(context.Background(), []string{srv.URL + "/a?url=/home", srv.URL + "/b?url=/home"})
			require.NoError(t, err)

			assert.LessOrEqual(t, hits.Load(), tt.maxHits)

			host := onlyHost(t, eng)
			assert.Equal(t, tt.verdict, host.Verdict)
			assert.Equal(t, tt.stopped, host.StoppedBy)
		})
	}
}

// TestBackOffIsPerHost keeps one host's refusal from ending the others.
func TestBackOffIsPerHost(t *testing.T) {
	t.Parallel()

	eng, srv, _ := carefulEngine(t, 0, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "127.0.0.1") {
			akamaiBlock(w)
		}
	})

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)

	_, err = eng.Run(context.Background(), []string{
		srv.URL + "/a?url=/home", "http://localhost:" + u.Port() + "/a?url=/home",
	})
	require.NoError(t, err)

	verdicts := map[string]model.Verdict{}
	for _, h := range eng.Coverage().Hosts {
		verdicts[strings.Split(h.Host, ":")[0]] = h.Verdict
	}

	assert.Equal(t, map[string]model.Verdict{
		"127.0.0.1": model.VerdictUntested, "localhost": model.VerdictTested,
	}, verdicts)
}
