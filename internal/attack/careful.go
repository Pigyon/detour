package attack

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"slices"
	"strconv"

	"github.com/nedlir/detour/internal/client"
	"github.com/nedlir/detour/internal/payload"
	"github.com/nedlir/detour/internal/pool"
)

// refusalLimit is how many probes in a row a host may refuse before it is left
// alone. One can be a rule about that payload. Three in a row is about us.
const refusalLimit = 3

// SetFirstPayloads makes a run send these to every source before any source
// gets the rest.
//
// Attacking source by source spends everything a host allows on the first one.
// This way a run that is cut short has tried the likeliest payloads
// everywhere, and one that is not has sent exactly the same requests.
func (e *Engine) SetFirstPayloads(payloads []payload.Payload) {
	e.first = slices.Clone(payloads)
}

// SetBackOff makes the engine stop sending to a host that refuses it: at once
// when a plain request meets a block page, and after refusalLimit refused
// payloads in a row otherwise.
func (e *Engine) SetBackOff(on bool) {
	e.backOff = on
}

// leaveAlone stops a host for the rest of the run, when the engine was told to
// back off.
func (e *Engine) leaveAlone(raw, reason string) {
	if !e.backOff {
		return
	}

	host := hostOf(raw)
	if e.client.StoppedReason(host) == "" {
		slog.Debug("leaving a host alone", "host", host, "reason", reason)
	}

	e.client.StopHost(host, reason)
}

// noteRefusal counts a refused payload towards leaving its host alone.
func (e *Engine) noteRefusal(raw, vendor string) {
	host := hostOf(raw)

	streak := 1

	if before, ok := e.refusals.Load(host); ok {
		if n, isInt := before.(int); isInt {
			streak = n + 1
		}
	}

	e.refusals.Store(host, streak)

	if streak >= refusalLimit {
		e.leaveAlone(raw, "it refused "+strconv.Itoa(streak)+" payloads in a row ("+vendor+")")
	}
}

// noteFailedProbe counts a probe that brought back no response.
func (e *Engine) noteFailedProbe(raw string, err error) {
	switch {
	case errors.Is(err, client.ErrNotSent):
		e.noteProbe(raw, probeNotSent)
	case errors.Is(err, client.ErrPushback):
		e.noteProbe(raw, probeRefused)
		e.noteRefusal(raw, "asking for less traffic")
	default:
		e.noteProbe(raw, probeUnanswered)
	}
}

// runInRounds sends the first payloads to every source, then the rest.
func (e *Engine) runInRounds(ctx context.Context, sources []string, found *collector) error {
	// Each source writes only its own slot.
	open := make([]*openSource, len(sources))

	indexes := make([]int, len(sources))
	for i := range sources {
		indexes[i] = i
	}

	err := pool.Run(ctx, e.concurrency, indexes, func(ctx context.Context, i int) error {
		if payload.HasKeyword(sources[i], e.keyword) {
			return nil
		}

		src, err := e.openSource(ctx, sources[i])
		if src == nil || err != nil {
			return err
		}

		src.proved, err = e.runPayloads(ctx, src, e.first)
		open[i] = src

		found.add(src.proved)

		return err
	})
	if err != nil {
		return err
	}

	rest := slices.DeleteFunc(slices.Clone(e.payloads), func(p payload.Payload) bool {
		return slices.Contains(e.first, p)
	})

	return pool.Run(ctx, e.concurrency, indexes, func(ctx context.Context, i int) error {
		if payload.HasKeyword(sources[i], e.keyword) {
			hits, err := e.attackMarked(ctx, sources[i])
			found.add(hits)

			return err
		}

		if open[i] == nil {
			return nil
		}

		hits, err := e.attackOpen(ctx, open[i], rest)
		found.add(hits)

		return err
	})
}

// hostnameOf drops the port from a host.
func hostnameOf(host string) string {
	return (&url.URL{Host: host}).Hostname()
}
