package attack

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/nedlir/detour/internal/model"
)

// sourceOutcome is how one source ended. A source with no outcome was never
// reached or was cut off, and is reported as unfinished.
type sourceOutcome int

const (
	sourceUnanswered sourceOutcome = iota
	sourceBlocked
	sourceNeedsSession
	sourceAttacked
)

// probeOutcome is what came back for one payload.
type probeOutcome int

const (
	probeUnanswered probeOutcome = iota
	probeRefused
	probeAnswered
	probeNotSent
)

// startCoverage resets the coverage and registers every source up front.
//
// Counting a source only when a worker picks it up loses the ones a budget
// never reached, which are exactly the ones that were not tested. Resetting
// matters when a budget runs in rounds: each round goes over the same sources
// again, so carrying the counts over would count them twice and keep a refusal
// that a later round got past.
//
// Hosts the scope guard refuses are left out. They are not gaps in the test.
func (e *Engine) startCoverage(sources []string) {
	e.coverageMu.Lock()
	defer e.coverageMu.Unlock()

	e.coverage = Coverage{}
	e.hosts = map[string]*model.HostCoverage{}

	for _, raw := range sources {
		u, err := url.Parse(raw)
		if err != nil || !e.client.Allows(u.Hostname()) {
			continue
		}

		key := coverageHost(u)

		host, ok := e.hosts[key]
		if !ok {
			host = &model.HostCoverage{Host: key}
			e.hosts[key] = host
		}

		host.URLs++
	}
}

// coverageHost names a URL's host for the report. Archives often spell out the
// default port, and that must not split one host into two.
func coverageHost(u *url.URL) string {
	host := strings.ToLower(u.Host)

	switch strings.ToLower(u.Scheme) {
	case "http":
		return strings.TrimSuffix(host, ":80")
	case "https":
		return strings.TrimSuffix(host, ":443")
	default:
		return host
	}
}

// updateHost applies fn to the registered host raw belongs to, if any.
func (e *Engine) updateHost(raw string, fn func(h *model.HostCoverage)) {
	u, err := url.Parse(raw)
	if err != nil {
		return
	}

	e.coverageMu.Lock()
	defer e.coverageMu.Unlock()

	if host, ok := e.hosts[coverageHost(u)]; ok {
		fn(host)
	}
}

func (e *Engine) noteSource(raw string, outcome sourceOutcome) {
	e.updateHost(raw, func(h *model.HostCoverage) {
		switch outcome {
		case sourceUnanswered:
			h.URLsUnanswered++
		case sourceBlocked:
			h.URLsBlocked++
		case sourceNeedsSession:
			h.URLsNeedSession++
		case sourceAttacked:
			h.URLsAttacked++
		}
	})
}

func (e *Engine) noteProbe(raw string, outcome probeOutcome) {
	e.updateHost(raw, func(h *model.HostCoverage) {
		switch outcome {
		case probeUnanswered:
			h.ProbesUnanswered++
		case probeRefused:
			h.ProbesRefused++
		case probeAnswered:
			h.ProbesAnswered++
		case probeNotSent:
			h.ProbesNotSent++
		}
	})

	if outcome == probeAnswered {
		e.refusals.Delete(hostOf(raw))
	}
}

// noteMiss counts a probe that came back without a destination.
//
// An endpoint that answers its plain request with a 403 is still attacked, and
// a payload it forbids is still a miss. It is not evidence that anything was
// tested: a block page detour does not recognize looks exactly the same.
func (e *Engine) noteMiss(raw string, status int) {
	if status == http.StatusForbidden {
		e.noteProbe(raw, probeRefused)

		return
	}

	e.noteProbe(raw, probeAnswered)
}

// noteRecovered counts a probe an earlier run already completed. The
// checkpoint does not keep the status, so a source that forbids its plain
// request is assumed to have forbidden the payload too.
func (e *Engine) noteRecovered(source, probed string, hit bool) {
	status, _ := e.baselineStatus.Load(endpointKey(source))
	if !hit && status == http.StatusForbidden {
		e.noteProbe(probed, probeRefused)

		return
	}

	e.noteProbe(probed, probeAnswered)
}

// hostCoverage snapshots the per-host tallies. The caller holds coverageMu.
func (e *Engine) hostCoverage() []model.HostCoverage {
	out := make([]model.HostCoverage, 0, len(e.hosts))

	for _, h := range e.hosts {
		host := *h
		ended := host.URLsAttacked + host.URLsBlocked + host.URLsNeedSession + host.URLsUnanswered
		host.URLsUnfinished = host.URLs - ended
		host.StoppedBy = e.client.StoppedReason(hostnameOf(host.Host))

		out = append(out, host)
	}

	return sortHosts(out)
}

// sortHosts judges every host and orders them, the least tested first, because
// those are the ones that need another look.
func sortHosts(hosts []model.HostCoverage) []model.HostCoverage {
	rank := map[model.Verdict]int{
		model.VerdictUntested:     0,
		model.VerdictPartlyTested: 1,
		model.VerdictTested:       2,
	}

	for i := range hosts {
		hosts[i].Verdict = hosts[i].Judge()
	}

	slices.SortFunc(hosts, func(a, b model.HostCoverage) int {
		return cmp.Or(cmp.Compare(rank[a.Verdict], rank[b.Verdict]), cmp.Compare(a.Host, b.Host))
	})

	return hosts
}

// Merge combines the coverage of two runs over different sources.
func (c Coverage) Merge(other Coverage) Coverage {
	out := Coverage{
		Sources:         c.Sources + other.Sources,
		Reachable:       c.Reachable + other.Reachable,
		Redirectors:     c.Redirectors + other.Redirectors,
		Params:          c.Params + other.Params,
		RedirectorURLs:  slices.Concat(c.RedirectorURLs, other.RedirectorURLs),
		Blocked:         c.Blocked + other.Blocked,
		BlockedProbes:   slices.Concat(c.BlockedProbes, other.BlockedProbes),
		AuthWalls:       slices.Concat(c.AuthWalls, other.AuthWalls),
		OpaqueEnvelopes: slices.Concat(c.OpaqueEnvelopes, other.OpaqueEnvelopes),
	}

	for _, tally := range []map[string]int{c.BlockedBy, other.BlockedBy} {
		for vendor, count := range tally {
			if out.BlockedBy == nil {
				out.BlockedBy = map[string]int{}
			}

			out.BlockedBy[vendor] += count
		}
	}

	index := map[string]int{}

	for _, h := range slices.Concat(c.Hosts, other.Hosts) {
		i, ok := index[h.Host]
		if !ok {
			index[h.Host] = len(out.Hosts)
			out.Hosts = append(out.Hosts, h)

			continue
		}

		out.Hosts[i] = out.Hosts[i].Add(h)
	}

	out.Hosts = sortHosts(out.Hosts)

	return out
}

// Unfinished returns the coverage with every attacked URL marked as still
// having payloads to send, for a run that learned of more and had no time left
// to send them. What was answered still counts.
func (c Coverage) Unfinished() Coverage {
	hosts := slices.Clone(c.Hosts)

	for i := range hosts {
		hosts[i].URLsUnfinished += hosts[i].URLsAttacked
		hosts[i].URLsAttacked = 0
	}

	c.Hosts = sortHosts(hosts)

	return c
}
