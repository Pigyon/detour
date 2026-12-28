package report_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/nedlir/detour/internal/model"
	"github.com/nedlir/detour/internal/report"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHostSummary(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		host     model.HostCoverage
		expected string
	}{
		{
			name:     "nothing missing",
			host:     model.HostCoverage{URLs: 3, URLsAttacked: 3, Params: 2, ProbesAnswered: 90},
			expected: "3 of 3 urls attacked, 2 parameters",
		},
		{
			name: "every kind of gap",
			host: model.HostCoverage{
				URLs: 11, URLsAttacked: 1, URLsBlocked: 2, URLsNeedSession: 1, URLsUnanswered: 3,
				URLsUnfinished: 4, Params: 1, ProbesRefused: 5, ProbesUnanswered: 6,
			},
			expected: "1 of 11 urls attacked, 1 parameters, 2 urls blocked, 1 urls need a session, " +
				"3 urls did not answer, 4 urls not finished, 5 probes refused, 6 probes unanswered",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.expected, report.HostSummary(tt.host))
		})
	}
}

// TestWriteHosts checks both places a reader looks: the machine format, and
// the run report, which otherwise says only that nothing was confirmed.
func TestWriteHosts(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	hosts := []model.HostCoverage{
		{Host: "blocked.test", Verdict: model.VerdictUntested, URLs: 2, URLsBlocked: 2},
		{Host: "open.test", Verdict: model.VerdictTested, URLs: 1, URLsAttacked: 1, ProbesAnswered: 9},
	}

	require.NoError(t, report.Write(dir, nil))
	require.NoError(t, report.WriteHosts(dir, hosts))

	var got []model.HostCoverage

	require.NoError(t, json.Unmarshal([]byte(readOut(t, dir, "hosts.json")), &got))
	assert.Equal(t, hosts, got)

	run := readOut(t, dir, "REPORT.md")
	assert.Contains(t, run, "No open redirects were confirmed.")
	assert.Contains(t, run, "- **untested**: `blocked.test` (0 of 2 urls attacked, 0 parameters, 2 urls blocked)")
	assert.Contains(t, run, "- **tested**: `open.test`")
}

// TestWriteHostsRemovesAStaleFile covers a passive run into a directory an
// earlier attack wrote to.
func TestWriteHostsRemovesAStaleFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	require.NoError(t, report.Write(dir, nil))
	require.NoError(t, report.WriteHosts(dir, []model.HostCoverage{{Host: "a.test", Verdict: model.VerdictTested}}))
	require.NoError(t, report.Write(dir, nil))
	require.NoError(t, report.WriteHosts(dir, nil))

	_, err := os.Stat(filepath.Join(dir, "hosts.json"))
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.NotContains(t, readOut(t, dir, "REPORT.md"), "## Hosts")
}
