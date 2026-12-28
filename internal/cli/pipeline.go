package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nedlir/detour/internal/adapter"
	"github.com/nedlir/detour/internal/attack"
	"github.com/nedlir/detour/internal/client"
	"github.com/nedlir/detour/internal/config"
	"github.com/nedlir/detour/internal/corpus"
	"github.com/nedlir/detour/internal/escalate"
	"github.com/nedlir/detour/internal/js"
	"github.com/nedlir/detour/internal/model"
	"github.com/nedlir/detour/internal/nuclei"
	"github.com/nedlir/detour/internal/report"
	"github.com/nedlir/detour/internal/resolve"
	"github.com/spf13/cobra"
)

// errNothingToAttack ends a run whose harvest left no injection point.
var errNothingToAttack = errors.New("nothing to attack: no injection points survived selection")

const (
	dirPerm  = 0o750
	filePerm = 0o600

	// surfaceStageTimeout bounds the whole surface stage (enumerate, resolve,
	// probe) so a hung source cannot stall a run before it ever reaches the
	// attack. Per-lookup limits live in the surface package; this is the
	// aggregate backstop.
	surfaceStageTimeout = 10 * time.Minute
)

// runPipeline is the end-to-end path: surface, harvest, select, attack, and
// optionally confirm. It is what `detour https://target.com` does.
//
// The attack runs twice around the crawl. What the archives already know is
// attacked first, because crawling a site is what gets a scanner blocked, and a
// host that blocks after the crawl has cost every payload meant for it.
// runPipelineTargets runs the whole pipeline once per target. A program whose
// scope spans several apex domains (a web host, an API host, a separate brand
// domain) needs one run each, since surface enumeration only expands the one
// apex it is given. With more than one target each writes into its own
// subdirectory of --out so their reports do not overwrite each other. One
// target failing is reported and the sweep moves on; a budget or Ctrl-C stops
// the whole sweep.
func runPipelineTargets(cmd *cobra.Command, targets []string, flags *reconFlags, headless bool) error {
	if len(targets) == 1 {
		return runPipeline(cmd, targets[0], flags, headless)
	}

	base := flags.outDir
	errs := []error{}

	for _, target := range targets {
		if cmd.Context().Err() != nil {
			break
		}

		flags.outDir = targetOutDir(base, target)

		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "\n=== target: %s ===\n", target)

		if err := runPipeline(cmd, target, flags, headless); err != nil {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "target %s failed: %v\n", target, err)
			errs = append(errs, fmt.Errorf("%s: %w", target, err))
		}
	}

	flags.outDir = base

	return errors.Join(errs...)
}

// warnTargetScope says loudly when a target named on the command line is not
// in the scope file. Its own pages are then refused as out of scope, so the
// harvest finds nothing and the run reports a hollow "0 findings" that reads
// as clean. The usual cause is a scope file with only a wildcard
// (*.example.com), which matches subdomains but not the apex example.com.
func warnTargetScope(cmd *cobra.Command, cfg config.Config, target string) {
	if cfg.ScopeFile == "" {
		return
	}

	guard, err := guardFromConfig(cfg)
	if err != nil {
		return
	}

	domain, _ := splitTarget(target)
	if domain == "" || guard.Allows(domain) {
		return
	}

	_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
		"WARNING: target %s is not in --scope-file, so its own pages cannot be crawled and the run will find "+
			"almost nothing; add %s explicitly (a wildcard *.%s matches subdomains, not the apex)\n",
		domain, domain, domain)
}

// targetOutDir places each target's output under its own subdirectory of the
// base --out so a multi-target sweep does not overwrite one report with the
// next. An empty base (no --out) stays empty: nothing is written to disk.
func targetOutDir(base, target string) string {
	if base == "" {
		return ""
	}

	return filepath.Join(base, slugify(target))
}

func runPipeline(cmd *cobra.Command, target string, flags *reconFlags, headless bool) error {
	cfg, ok := config.FromContext(cmd.Context())
	if !ok {
		return errors.New("config not loaded")
	}

	// Checked before recon, which is the expensive part: a misspelled
	// mechanism would otherwise surface subdomains, crawl the target, and
	// attack it, only to refuse to print what it found.
	allow, err := report.ParseFilter(flags.filter)
	if err != nil {
		return err
	}

	budget, err := newAttackBudget(cfg)
	if err != nil {
		return err
	}

	if err := report.Prepare(flags.outDir); err != nil {
		return err
	}

	c, release, err := targetClient(cmd.Context(), cfg)
	if err != nil {
		return err
	}

	defer release()

	warnTargetScope(cmd, cfg, target)

	// Verified before recon, the expensive part: a run that must be
	// authenticated should fail at once rather than surface, crawl, and attack
	// the target anonymously.
	if err := c.VerifyAuth(cmd.Context()); err != nil {
		return err
	}

	// A lost session cancels the attack the same way a budget or Ctrl-C does.
	// The watcher also re-reads the cookies file on its interval, which keeps
	// every stage sharing this client authenticated.
	ctx, stop := context.WithCancel(cmd.Context())
	defer stop()

	c.WatchAuth(ctx, stop)

	found := newDiscovery(cmd, cfg, c, target, flags)
	urls := found.fromArchives(ctx)

	// --passive says detour never touches the target, and the attack engine is
	// the stage that spends requests on payloads. Running it anyway made the
	// flag a lie, which matters most to the operator who set it because their
	// testing window had closed.
	if flags.passive {
		warnHarvest(cmd, found.harvested)

		if len(urls) == 0 {
			return errNothingToAttack
		}

		return writeAttackOutput(cmd, passiveFindings(cmd, urls, flags), allow, flags.outDir, attack.Coverage{})
	}

	eng := newEngine(c, cfg, flags.keyword)

	// A full pipeline run defaults to resumable rather than requiring the
	// operator to know, before a run that might need interrupting, that they
	// should have passed --resume. Two kills this project's own testing hit
	// both lost every attempt made so far because the flag had not been set.
	resume := flags.resume
	if resume == "" {
		resume = defaultResumePath(target, flags.outDir)
		slog.Debug("resuming from checkpoint by default", "path", resume)
	}

	closer, err := attachCheckpoint(eng, resume)
	if err != nil {
		return err
	}

	defer closer()

	passes := &attackPasses{cmd: cmd, eng: eng, budget: budget, found: found, headless: headless}

	result, err := passes.run(ctx, urls)
	if err != nil {
		return err
	}

	reportCoverage(cmd, result.coverage)

	findings := result.findings
	findings = append(findings, maybeNuclei(cmd, cfg, result.urls, flags.nuclei)...)

	findings = maybeConfirm(cmd, cfg, findings, headless, flags.outDir)
	findings = maybeEscalate(findings, flags.escalate)

	return writeAttackOutput(cmd, findings, allow, flags.outDir, result.coverage)
}

// passiveFindings reports what a run can know without sending the target a
// single payload: the selected injection points, and nothing claimed about
// them.
func passiveFindings(cmd *cobra.Command, urls []string, flags *reconFlags) []model.Finding {
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
		"passive: %d injection points selected, no payloads sent\n", len(urls))

	return maybeEscalate(nil, flags.escalate)
}

// maybeNuclei runs an installed nuclei binary over the same urls.
//
// It is a second opinion, so nothing about the run depends on it: a missing
// binary is reported once and the findings detour produced itself stand
// unchanged. nuclei inherits the operator's rate limit and proxy so it cannot
// be louder than the run that invoked it.
func maybeNuclei(cmd *cobra.Command, cfg config.Config, urls []string, enabled bool) []model.Finding {
	if !enabled || len(urls) == 0 {
		return nil
	}

	found, err := nuclei.Run(cmd.Context(), nuclei.Options{
		RateLimit: int(cfg.Rate),
		Timeout:   cfg.Timeout * nucleiTimeoutFactor,
		Proxy:     cfg.Proxy,
	}, urls)
	if err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nuclei: skipped (%v)\n", err)

		return nil
	}

	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nuclei: %d results\n", len(found))

	return found
}

// nucleiTimeoutFactor stretches the per-request timeout into a budget for a
// whole external scan.
const nucleiTimeoutFactor = 60

// maybeEscalate attaches escalation capabilities when asked.
//
// The stage is a pure function with no network access, so turning it on can
// never cause a request. What it adds is a reading of what the finding already
// proves, never a demonstration of it.
func maybeEscalate(findings []model.Finding, on bool) []model.Finding {
	if !on {
		return findings
	}

	return escalate.AnalyzeAll(findings)
}

// maxJSPages bounds the client-side pass. Reading a bundle is cheap, but
// fetching one per selected URL is not, and pages on one site share scripts.
const maxJSPages = 20

// jsFindings reads client-side code on the selected pages and returns its
// candidates.
func jsFindings(
	cmd *cobra.Command,
	c *client.Client,
	urls []string,
	flags *reconFlags,
) ([]model.Finding, []string) {
	if !flags.js || flags.passive || len(urls) == 0 {
		return nil, nil
	}

	fetcher := &httpFetcher{client: c}
	out := []model.Finding{}
	allowed := []string{}
	seen := map[string]struct{}{}

	for _, raw := range urls {
		if len(seen) >= maxJSPages {
			break
		}

		page := withoutQuery(raw)
		if _, dup := seen[page]; dup {
			continue
		}

		seen[page] = struct{}{}

		report, err := js.CollectPage(cmd.Context(), fetcher, page)
		if err != nil {
			slog.Debug("js stage skipped a page", "page", page, "reason", err)

			continue
		}

		out = append(out, report.Findings()...)

		// The hosts a guard trusts are the ones the allowlist-bypass payloads
		// have to wear. This stage is the only place they are discoverable.
		allowed = append(allowed, report.Allowlists()...)
	}

	if len(out) > 0 {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "js: %d client-side candidates from %d pages\n", len(out), len(seen))
	}

	return out, allowed
}

// withoutQuery reduces a selected URL to the page that serves it. The scripts
// are the same whatever the query string was.
func withoutQuery(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}

	parsed.RawQuery = ""
	parsed.Fragment = ""

	return parsed.String()
}

// onTarget keeps only the URLs that belong to the target's own domain.
//
// A scope file is the hard boundary and is checked again on every request, but
// it is optional, and an operator who forgot one should still not have their
// run aimed at whatever an archive happened to return.
func onTarget(urls []string, domain string) []string {
	if domain == "" {
		return urls
	}

	out := make([]string, 0, len(urls))

	for _, raw := range urls {
		parsed, err := url.Parse(raw)
		if err != nil {
			continue
		}

		if resolve.HostSuffix(parsed.Hostname(), domain) {
			out = append(out, raw)
		}
	}

	return out
}

// withTarget puts the explicitly named target first.
//
// First, because a host may only take so many requests. What the operator
// typed must not lose its turn to a hundred archived URLs. Under --vendor-only
// they asked for a narrow sweep, so the target is not forced in.
func withTarget(urls []string, base string, vendorOnly bool) []string {
	if vendorOnly {
		return urls
	}

	normalized, ok := corpus.Normalize(base)
	if !ok {
		return urls
	}

	return append([]string{normalized}, without(urls, []string{normalized})...)
}

func surfaceOrigins(cmd *cobra.Command, cfg config.Config, domain string, flags *reconFlags) []string {
	if flags.passive {
		return nil
	}

	if flags.skipSurface {
		slog.Debug("skipping surface stage", "reason", "--skip-surface")

		return nil
	}

	// It probes every host with a client of its own, which is the traffic the
	// browser is there to avoid.
	if cfg.ViaBrowser != "" {
		slog.Debug("skipping surface stage", "reason", "--via-browser")

		return nil
	}

	mapper, err := newMapper(cfg)
	if err != nil {
		slog.Warn("skipping surface stage", "reason", err)

		return nil
	}

	// The surface stage gets its own wall-clock bound so a hung enumeration or
	// lookup cannot stall the whole run: --budget covers the attack, not this.
	ctx, cancel := context.WithTimeout(cmd.Context(), surfaceStageTimeout)
	defer cancel()

	result := mapper.Run(ctx, domain)

	if len(result.Priority()) > 0 {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
			"surface: %d hosts, %d delegated to a click-wrapper vendor\n",
			len(result.Hosts), len(result.Priority()))
	}

	if flags.outDir != "" {
		if err := writeArtifact(flags.outDir, "surface.json", result); err != nil {
			slog.Warn("could not write surface.json", "reason", err)
		}
	}

	return result.Origins()
}

func writePipelineArtifacts(outDir string, harvested []string, selected []corpus.Entry) {
	if outDir == "" {
		return
	}

	if err := writeArtifact(outDir, "harvested.json", harvested); err != nil {
		slog.Warn("could not write harvested.json", "reason", err)
	}

	if err := writeArtifact(outDir, "selected.json", selected); err != nil {
		slog.Warn("could not write selected.json", "reason", err)
	}
}

// loadURLs reads a URL source through the existing adapters, so select
// accepts everything attack does.
func loadURLs(cmd *cobra.Command, source string) ([]string, error) {
	if source != "-" {
		return adapter.LoadPath(source)
	}

	raw, err := io.ReadAll(cmd.InOrStdin())
	if err != nil {
		return nil, fmt.Errorf("reading urls from stdin: %w", err)
	}

	return adapter.LoadBytes(raw, "stdin")
}

// defaultResumePath picks where an unresumed pipeline run's checkpoint lives.
//
// --out already names a directory the operator chose for this target, so the
// checkpoint goes there and survives alongside the rest of the run's output.
// Without --out there is nowhere stable to put it, so it falls back to the
// OS temp directory under a name derived from the target: stable across
// retries of the same target, distinct across different ones.
func defaultResumePath(target, outDir string) string {
	const resumeFile = "resume.ndjson"

	if outDir != "" {
		return filepath.Join(outDir, resumeFile)
	}

	return filepath.Join(os.TempDir(), "detour-resume-"+slugify(target)+".ndjson")
}

// slugify turns a target into a filesystem-safe fragment. It only has to be
// stable and distinct, not reversible.
func slugify(s string) string {
	var b strings.Builder

	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}

	return b.String()
}

func scopedClient(cfg config.Config) (*client.Client, error) {
	guard, err := guardFromConfig(cfg)
	if err != nil {
		return nil, err
	}

	return client.New(cfg, guard)
}

// writeJSON prints a value as indented JSON with a one-line summary on stderr.
func writeJSON(cmd *cobra.Command, value any, summary string) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")

	if err := enc.Encode(value); err != nil {
		return fmt.Errorf("writing output: %w", err)
	}

	_, err := fmt.Fprintln(cmd.ErrOrStderr(), summary)

	return err
}

func writeArtifact(dir, name string, value any) error {
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("creating output directory: %w", err)
	}

	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding %s: %w", name, err)
	}

	if err := os.WriteFile(filepath.Join(dir, name), append(raw, '\n'), filePerm); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}

	return nil
}
