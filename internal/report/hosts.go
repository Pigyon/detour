package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nedlir/detour/internal/model"
)

// fileHosts holds the verdict on every host. Unlike untested.json it is
// written for a clean run too: that a host was tested is a result.
const fileHosts = "hosts.json"

// HostSummary explains a verdict in one line: what was attacked, and every
// reason something was not.
func HostSummary(h model.HostCoverage) string {
	parts := []string{
		fmt.Sprintf("%d of %d urls attacked", h.URLsAttacked, h.URLs),
		fmt.Sprintf("%d parameters", h.Params),
	}

	gaps := []struct {
		count int
		label string
	}{
		{h.URLsBlocked, "urls blocked"},
		{h.URLsNeedSession, "urls need a session"},
		{h.URLsUnanswered, "urls did not answer"},
		{h.URLsUnfinished, "urls not finished"},
		{h.ProbesRefused, "probes refused"},
		{h.ProbesUnanswered, "probes unanswered"},
		{h.ProbesNotSent, "probes not sent"},
	}

	for _, gap := range gaps {
		if gap.count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", gap.count, gap.label))
		}
	}

	if h.StoppedBy != "" {
		parts = append(parts, "stopped because "+h.StoppedBy)
	}

	return strings.Join(parts, ", ")
}

// WriteHosts writes hosts.json into dir and adds the verdicts to the run
// report, which WriteVersion must already have written. Without them the
// report of a run that was blocked everywhere reads like a clean one.
//
// No hosts means nothing was attacked, as in a passive run. An earlier run's
// hosts.json is removed then, so it cannot be read as this run's result.
func WriteHosts(dir string, hosts []model.HostCoverage) error {
	path := filepath.Join(dir, fileHosts)

	if len(hosts) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("removing old host verdicts: %w", err)
		}

		return nil
	}

	raw, err := json.MarshalIndent(hosts, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding host verdicts: %w", err)
	}

	if err := writeFile(path, append(raw, '\n')); err != nil {
		return err
	}

	return appendHosts(filepath.Join(dir, fileReport), hosts)
}

func appendHosts(path string, hosts []model.HostCoverage) error {
	existing, err := os.ReadFile(path) //nolint:gosec // G304: path is the run report this package wrote.
	if err != nil {
		return fmt.Errorf("reading run report: %w", err)
	}

	var b strings.Builder

	b.Write(existing)
	b.WriteString("\n## Hosts\n\n")
	b.WriteString("No findings on a host means it is clean only where the verdict is tested.\n\n")

	for _, h := range hosts {
		fmt.Fprintf(&b, "- **%s**: `%s` (%s)\n", h.Verdict, h.Host, HostSummary(h))
	}

	return writeFile(path, []byte(b.String()))
}
