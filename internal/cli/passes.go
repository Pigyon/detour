package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/nedlir/detour/internal/attack"
	"github.com/nedlir/detour/internal/model"
	"github.com/spf13/cobra"
)

// attackPasses attacks what is known before crawling, then crawls, then
// attacks what the crawl added.
type attackPasses struct {
	cmd      *cobra.Command
	eng      *attack.Engine
	budget   *attackBudget
	found    *discovery
	headless bool
}

// passResult is what one or more passes over the target produced.
type passResult struct {
	urls     []string
	findings []model.Finding
	coverage attack.Coverage
	finished bool
}

// run attacks archived first and then whatever the target itself reveals.
func (p *attackPasses) run(ctx context.Context, archived []string) (passResult, error) {
	targets := attack.ChainTargetsFrom(archived)
	p.eng.SetChainTargets(targets)

	first, err := p.attack(ctx, archived)
	if err != nil {
		return passResult{}, err
	}

	if reason := p.whyNoCrawl(ctx, first); reason != "" {
		_, _ = fmt.Fprintf(p.cmd.ErrOrStderr(),
			"crawl: skipped, %s; anything only a crawl would find is untested\n", reason)
		warnHarvest(p.cmd, p.found.harvested)

		if len(archived) == 0 {
			return passResult{}, errNothingToAttack
		}

		return first, nil
	}

	all := p.found.fromTarget(ctx, p.headless)
	if len(all) == 0 {
		return passResult{}, errNothingToAttack
	}

	// The js stage reads what a validator trusts. It fetches pages and their
	// scripts, so it belongs with the crawl, and the archived URLs are gone
	// over again below when it learns a name their payloads could have worn.
	clientSide, allowed := jsFindings(p.cmd, p.found.client, all, p.found.flags)
	allTargets := attack.ChainTargetsFrom(all)

	p.eng.SetTrustedHosts(allowed)
	p.eng.SetChainTargets(allTargets)

	second, err := p.attack(ctx, without(all, archived))
	if err != nil {
		return passResult{}, err
	}

	result := passResult{
		urls:     all,
		findings: mergeFindings(first.findings, second.findings),
		coverage: first.coverage.Merge(second.coverage),
	}

	if len(allowed) > 0 || len(without(allTargets, targets)) > 0 {
		again, err := p.repeat(ctx, archived, first, second)
		if err != nil {
			return passResult{}, err
		}

		result.findings = mergeFindings(result.findings, again.findings)
		result.coverage = again.coverage.Merge(second.coverage)
	}

	// The client-side class is only reachable through the js stage: without it
	// a run produces no OR-C01 or OR-C02 candidate, and the browser stage only
	// promotes candidates that already exist.
	result.findings = append(result.findings, clientSide...)

	return result, nil
}

// whyNoCrawl returns the reason not to crawl, or nothing when there is none.
func (p *attackPasses) whyNoCrawl(ctx context.Context, first passResult) string {
	switch {
	case p.found.cfg.ViaBrowser != "":
		return "--via-browser keeps its few requests for payloads"
	case !first.finished, !p.canContinue(ctx):
		return "the run stopped before it"
	default:
		return ""
	}
}

// repeat attacks the archived URLs with what the crawl taught the engine. The
// checkpoint answers for every payload already sent, so this costs the new
// ones and the few probes the checkpoint does not hold.
//
// When it cannot finish, the first pass still counts for what it tested, but
// those URLs are no longer reported as done.
func (p *attackPasses) repeat(ctx context.Context, archived []string, first, second passResult) (passResult, error) {
	if !second.finished || !p.canContinue(ctx) {
		return passResult{coverage: first.coverage.Unfinished()}, nil
	}

	again, err := p.attack(ctx, archived)
	if err != nil {
		return passResult{}, err
	}

	if !again.finished {
		again.coverage = first.coverage.Unfinished()
	}

	return again, nil
}

func (p *attackPasses) attack(ctx context.Context, urls []string) (passResult, error) {
	if len(urls) == 0 {
		return passResult{finished: true}, nil
	}

	findings, finished, err := p.budget.run(ctx, p.cmd, p.eng, urls)
	if err != nil && !noteStopped(p.cmd, err) {
		return passResult{}, err
	}

	return passResult{urls: urls, findings: findings, coverage: p.eng.Coverage(), finished: finished}, nil
}

// canContinue reports whether there is time left for another pass.
func (p *attackPasses) canContinue(ctx context.Context) bool {
	return ctx.Err() == nil && !p.budget.spent()
}

// without returns the items of all that are not in known, in order.
func without[T comparable](all, known []T) []T {
	skip := make(map[T]struct{}, len(known))
	for _, item := range known {
		skip[item] = struct{}{}
	}

	out := make([]T, 0, len(all))

	for _, item := range all {
		if _, dup := skip[item]; !dup {
			out = append(out, item)
		}
	}

	return out
}

// mergeFindings adds the findings of a later pass, leaving out the ones an
// earlier pass already has. Going over a source again hands its findings back,
// and the same request must not be reported twice.
func mergeFindings(earlier, later []model.Finding) []model.Finding {
	identity := func(f model.Finding) string {
		return strings.Join([]string{
			f.TechniqueID, f.Mechanism, f.ProbeURL, f.Candidate.SourceURL, f.Candidate.ParamName, f.Payload,
		}, "\x00")
	}

	known := map[string]struct{}{}
	for _, f := range earlier {
		known[identity(f)] = struct{}{}
	}

	out := slices.Clone(earlier)

	for _, f := range later {
		if _, dup := known[identity(f)]; !dup {
			out = append(out, f)
		}
	}

	return out
}
