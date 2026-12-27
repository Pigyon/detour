package cli_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nedlir/detour/internal/cli"
	"github.com/nedlir/detour/internal/report"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runAttack runs the attack command over urls and returns stderr and the
// output directory.
func runAttack(t *testing.T, urls string, extra ...string) (string, string) {
	t.Helper()

	list := filepath.Join(t.TempDir(), "urls.txt")
	require.NoError(t, os.WriteFile(list, []byte(urls), 0o600))

	dir := t.TempDir()
	errOut := new(bytes.Buffer)

	cmd := cli.NewRoot()
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(errOut)
	cmd.SetArgs(attackArgs(append(append([]string{}, extra...), flagOut, dir, list)...))

	require.NoError(t, cmd.Execute())

	return errOut.String(), dir
}

func readUntested(t *testing.T, dir string) report.Untested {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join(dir, "untested.json")) //nolint:gosec // G304: dir is t.TempDir output.
	require.NoError(t, err)

	var u report.Untested
	require.NoError(t, json.Unmarshal(raw, &u))

	return u
}

// TestAttackCommandReportsBlockedProbesAsUntested is the operator's view of a
// WAF: the summary says the probes were refused and by whom, and --out keeps
// the list, instead of a bare "0 findings".
func TestAttackCommandReportsBlockedProbesAsUntested(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/go" && r.URL.Query().Get("url") == "https://allowed.lab/" &&
			r.Header.Get("X-Forwarded-Host") == "" {
			w.WriteHeader(http.StatusOK)

			return
		}

		w.Header().Set("Cf-Mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)

	stderr, dir := runAttack(t, srv.URL+"/go?url=https://allowed.lab/\n")

	assert.Contains(t, stderr, "untested:")
	assert.Contains(t, stderr, "cloudflare")

	u := readUntested(t, dir)
	assert.Positive(t, u.Blocked)
	assert.Equal(t, u.Blocked, u.BlockedBy["cloudflare"])
	assert.NotEmpty(t, u.BlockedProbes)
	assert.Empty(t, u.AuthWalls)
}

// TestAttackCommandReportsAuthWalls lists walled sources and says how to test
// them, and --attack-auth-walls sends the payloads anyway.
func TestAttackCommandReportsAuthWalls(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/users/sign_in", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	source := srv.URL + "/account?next=https://allowed.lab/"

	stderr, dir := runAttack(t, source+"\n")
	assert.Contains(t, stderr, "needs auth: 1 urls")

	u := readUntested(t, dir)
	require.Len(t, u.AuthWalls, 1)
	assert.Equal(t, source, u.AuthWalls[0].URL)
	assert.Equal(t, "/users/sign_in", u.AuthWalls[0].Location)

	stderr, dir = runAttack(t, source+"\n", "--attack-auth-walls")
	assert.NotContains(t, stderr, "needs auth")

	_, err := os.Stat(filepath.Join(dir, "untested.json"))
	assert.True(t, os.IsNotExist(err))
}

// TestAttackCommandPrintsAVerdictPerHost is the run that used to end in a bare
// "0 findings" for a blocked host and a clean one alike.
func TestAttackCommandPrintsAVerdictPerHost(t *testing.T) {
	t.Parallel()

	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(open.Close)

	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<H1>Access Denied</H1> Reference&#32;&#35;18&#46;5f1d2017"))
	}))
	t.Cleanup(blocked.Close)

	stderr, dir := runAttack(t, open.URL+"/go?url=/\n"+blocked.URL+"/go?url=/\n")

	openHost := strings.TrimPrefix(open.URL, "http://")
	blockedHost := strings.TrimPrefix(blocked.URL, "http://")

	assert.Contains(t, stderr, "verdict: "+openHost+" tested (1 of 1 urls attacked, 1 parameters)\n")
	assert.Contains(t, stderr, "verdict: "+blockedHost+" untested (0 of 1 urls attacked, 0 parameters, 1 urls blocked)\n")
	assert.Contains(t, stderr, "akamai 1")
	assert.Contains(t, stderr, "0 findings\n")

	raw, err := os.ReadFile(filepath.Join(dir, "REPORT.md")) //nolint:gosec // G304: dir is t.TempDir output.
	require.NoError(t, err)
	assert.Contains(t, string(raw), "**untested**: `"+blockedHost+"`")
	assert.FileExists(t, filepath.Join(dir, "hosts.json"))
}

// TestAttackCommandSaysWhenEverythingIsOutOfScope covers a scope file that
// matches none of the urls: nothing was sent, so nothing can be clean.
func TestAttackCommandSaysWhenEverythingIsOutOfScope(t *testing.T) {
	t.Parallel()

	scopeFile := filepath.Join(t.TempDir(), "scope.txt")
	require.NoError(t, os.WriteFile(scopeFile, []byte("in-scope.test\n"), 0o600))

	stderr, _ := runAttack(t, "https://elsewhere.test/go?url=/\n", "--scope-file", scopeFile)

	assert.Contains(t, stderr, "verdict: untested, every url is out of scope\n")
}
