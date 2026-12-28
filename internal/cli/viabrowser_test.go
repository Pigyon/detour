package cli_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nedlir/detour/internal/browser/browsertest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	flagBrowser = "--via-browser"
	cmdAttack   = "attack"
)

// urlList writes urls to a file for the attack command.
func urlList(t *testing.T, urls ...string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "urls.txt")
	require.NoError(t, os.WriteFile(path, []byte(strings.Join(urls, "\n")+"\n"), 0o600))

	return path
}

// TestViaBrowserConflicts refuses what would otherwise be ignored quietly.
func TestViaBrowserConflicts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{"--tls-impersonate", []string{"--tls-impersonate", "chrome", "--user-agent", "x"}},
		{"--cookie", []string{"--cookie", "a=b"}},
		{"--cookies-file", []string{"--cookies-file", "jar.txt"}},
		{"--proxy", []string{"--proxy", "http://127.0.0.1:8080"}},
		{"--deep", []string{"--deep"}},
		{"--headless", []string{"--headless"}},
		{"--nuclei", []string{"--nuclei"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cmd := newRootWith(t, append([]string{flagBrowser, "https://app.test/"}, tt.args...))
			require.ErrorContains(t, cmd.Execute(), tt.name+" cannot be used with --via-browser")
		})
	}
}

func TestViaBrowserSaysHowToStartOne(t *testing.T) {
	t.Parallel()

	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()

	list := urlList(t, "https://app.test/go?url=/")

	err := newRootWith(t, []string{cmdAttack, flagBrowser + "=" + gone.URL, list}).Execute()
	require.ErrorContains(t, err, "--remote-debugging-port=9222")
}

// TestViaBrowser is the reason for the flag, end to end. The server turns away
// anything that is not a browser and has an open redirect behind that.
//
//nolint:tparallel,paralleltest // The cases share a browser on purpose.
func TestViaBrowser(t *testing.T) {
	t.Parallel()

	endpoint := browsertest.Start(t)

	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dest := r.URL.Query().Get(urlParam); dest != "" {
			w.Header()["Location"] = []string{dest}
			w.WriteHeader(http.StatusFound)
		}
	})

	t.Run("finds what a script cannot reach", func(t *testing.T) {
		srv := httptest.NewServer(browsertest.BlockScripts(redirect))
		t.Cleanup(srv.Close)

		target := srv.URL + goPath + "?url=/home"

		out, errOut := pipelineRun(t, target, "--crawl=false")
		assert.Empty(t, out)
		assert.Contains(t, errOut, " untested (")

		out, errOut = pipelineRun(t, target, flagBrowser+"="+endpoint, "--max-requests", "30")
		assert.Contains(t, out, `"technique_id"`)
		assert.Contains(t, errOut, "crawl: skipped, --via-browser")
		assert.Contains(t, errOut, " partly tested (")
		assert.Contains(t, errOut, "the limit of 30 requests was reached")
	})

	t.Run("stops at a block page", func(t *testing.T) {
		var hits atomic.Int64

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			browsertest.Block(w)
		}))
		t.Cleanup(srv.Close)

		list := urlList(t, srv.URL+"/a?url=/home", srv.URL+"/b?url=/home", srv.URL+"/c?url=/home")

		_, errOut := runCLI(t, []string{flagRate, "500", cmdAttack, flagBrowser + "=" + endpoint, list})

		assert.Equal(t, int64(1), hits.Load())
		assert.Contains(t, errOut, " untested (")
		assert.Contains(t, errOut, "stopped because it answered with a block page (akamai)")
	})

	t.Run("identifies the researcher", func(t *testing.T) {
		var tagged, untagged atomic.Int64

		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Researcher") == "someone" && strings.HasSuffix(r.Header.Get("User-Agent"), "tag") {
				tagged.Add(1)
			} else {
				untagged.Add(1)
			}
		}))
		t.Cleanup(srv.Close)

		_, errOut := runCLI(t, []string{
			flagRate, "500", cmdAttack, flagBrowser + "=" + endpoint, "--max-requests", "15",
			"--header", "X-Researcher: someone", "--user-agent", "Mozilla/5.0 tag", urlList(t, srv.URL+goPath+"?url=/home"),
		})
		assert.Contains(t, errOut, "the limit of 15 requests was reached")

		assert.Equal(t, int64(15), tagged.Load())
		assert.Zero(t, untagged.Load())
	})
}
