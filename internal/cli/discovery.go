package cli

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/nedlir/detour/internal/client"
	"github.com/nedlir/detour/internal/config"
	"github.com/nedlir/detour/internal/corpus"
	"github.com/nedlir/detour/internal/harvest"
	"github.com/spf13/cobra"
)

// discovery collects the URLs of one target in two steps: what can be learned
// quietly, and what takes a crawl of the target to learn.
type discovery struct {
	cmd    *cobra.Command
	cfg    config.Config
	client *client.Client
	flags  *reconFlags

	domain string
	base   string
	named  bool // the target was given as a URL, so there is no domain to enumerate

	harvester *harvest.Harvester
	harvested harvest.Result
	// raw is every URL collected so far, in the order it was found. The order
	// matters: selection keeps the first few URLs of each shape, so a later
	// step can only add to what an earlier one selected.
	raw []string
}

func newDiscovery(
	cmd *cobra.Command, cfg config.Config, c *client.Client, target string, flags *reconFlags,
) *discovery {
	domain, base := splitTarget(target)

	return &discovery{
		cmd: cmd, cfg: cfg, client: c, flags: flags,
		domain: domain, base: base, named: strings.Contains(target, "://"),
		harvester: newHarvester(cfg, c, flags),
	}
}

// fromArchives returns the injection points known without crawling: the ones
// in public archives, the surface hosts, and the target itself.
func (d *discovery) fromArchives(ctx context.Context) []string {
	// Surface only helps when the target is a domain rather than one URL, and
	// it is the stage most likely to be unavailable, so its failure is a
	// warning rather than the end of the run.
	if !d.named {
		d.raw = append(d.raw, surfaceOrigins(d.cmd, d.cfg, d.domain, d.flags)...)
	}

	d.harvested = d.harvester.Archives(ctx, d.domain)
	d.raw = append(d.raw, d.harvested.URLs...)
	d.raw = append(d.raw, d.base)

	urls, _ := d.choose()

	_, _ = fmt.Fprintf(d.cmd.ErrOrStderr(),
		"archives: %d urls, selected %d injection points\n", len(d.harvested.URLs), len(urls))

	return urls
}

// fromTarget crawls the target and returns every injection point known by
// then, the archived ones included.
func (d *discovery) fromTarget(ctx context.Context, headless bool) []string {
	crawled := d.harvester.Target(ctx, d.base)
	d.harvested = d.harvested.Merge(crawled)
	d.raw = append(d.raw, crawled.URLs...)

	warnHarvest(d.cmd, d.harvested)

	// With the browser on, a crawl of the target discovers the runtime URLs a
	// single-page app builds in JavaScript: nav routes and XHR or fetch calls
	// that never appear in the server HTML the harvest reads. They flow through
	// the same selection as every other harvested URL.
	if headless {
		d.raw = append(d.raw, crawlDiscover(d.cmd, d.cfg, []string{d.base})...)
	}

	urls, selected := d.choose()

	if d.flags.deep {
		urls = append(urls, deepDiscover(ctx, d.client, onTarget(d.raw, d.domain), selected)...)
	}

	_, _ = fmt.Fprintf(d.cmd.ErrOrStderr(),
		"harvested %d urls, selected %d injection points\n", len(d.harvested.URLs), len(urls))

	return urls
}

// choose ranks what was collected so far and writes it to --out.
func (d *discovery) choose() ([]string, []corpus.Entry) {
	for _, msg := range d.harvested.Errors {
		slog.Debug("harvest source failed", "reason", msg)
	}

	// Archives answer with whatever they have indexed, and for some targets
	// most of it belongs to somebody else. Without this filter a run attacks
	// third parties, which is the one mistake that ends a bounty account.
	selected := selectFrom(onTarget(d.raw, d.domain), d.flags.vendorOnly)

	urls := make([]string, 0, len(selected)+1)
	for _, entry := range selected {
		urls = append(urls, entry.URL)
	}

	writePipelineArtifacts(d.flags.outDir, d.harvested.URLs, selected)

	// A target named on the command line is always attacked, even when
	// selection would not have picked it. The operator asked for it by name,
	// and selection exists to rank a harvest, not to overrule a request.
	return appendTarget(urls, d.base, d.flags.vendorOnly), selected
}
