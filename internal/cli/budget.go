package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/nedlir/detour/internal/attack"
	"github.com/nedlir/detour/internal/config"
	"github.com/nedlir/detour/internal/model"
	"github.com/spf13/cobra"
)

// attackBudget hands out the --budget-expand rounds.
//
// It outlives a single engine run because the pipeline attacks more than once,
// and the rounds bound the attack as a whole. Starting the list over for every
// pass would let a run take several times what the operator allowed.
type attackBudget struct {
	total int
	// left holds the rounds not used up yet, the first one reduced by what
	// earlier passes already spent of it. Empty with a zero total means no
	// --budget-expand: the context alone decides when to stop.
	left []time.Duration
}

func newAttackBudget(cfg config.Config) (*attackBudget, error) {
	rounds, err := cfg.BudgetRounds()
	if err != nil {
		return nil, err
	}

	return &attackBudget{total: len(rounds), left: rounds}, nil
}

// spent reports whether every round has been used up.
func (b *attackBudget) spent() bool {
	return b.total > 0 && len(b.left) == 0
}

// run attacks urls, honoring --budget-expand: each time a round's budget cuts
// the run short it resumes under the next budget (the checkpoint re-emits what
// was already proved, so findings accumulate rather than reset), until a round
// finishes within its budget or the list is exhausted. With no --budget-expand
// it runs once under ctx, where the single --budget or no limit already
// applies.
//
// finished is false when the attack was cut before it got through urls.
func (b *attackBudget) run(
	ctx context.Context, cmd *cobra.Command, eng *attack.Engine, urls []string,
) (findings []model.Finding, finished bool, err error) {
	if b.total == 0 {
		findings, err = eng.Run(ctx, urls)

		return findings, err == nil, err
	}

	for !b.spent() {
		budget := b.left[0]

		got, runErr := runRound(ctx, eng, urls, budget, b)
		if got != nil {
			findings = got
		}

		// Only a round that ran out its own budget advances to the next one. A
		// clean finish, a real error, or the parent context being cancelled
		// (Ctrl-C, a lost session) all end the loop here.
		if !errors.Is(runErr, context.DeadlineExceeded) || ctx.Err() != nil {
			return findings, runErr == nil, runErr
		}

		b.left = b.left[1:]

		if !b.spent() {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
				"budget round %d of %d (%s) ran out, resuming with more time\n",
				b.total-len(b.left), b.total, budget.Round(time.Millisecond))
		}
	}

	_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
		"all %d budget rounds used; reporting what was proved so far\n", b.total)

	return findings, false, nil
}

// attackWithinBudget attacks urls once, with the whole budget to itself. Being
// stopped is not an error: what was proved by then is returned.
func attackWithinBudget(
	ctx context.Context, cmd *cobra.Command, eng *attack.Engine, urls []string, cfg config.Config,
) ([]model.Finding, error) {
	budget, err := newAttackBudget(cfg)
	if err != nil {
		return nil, err
	}

	findings, _, err := budget.run(ctx, cmd, eng, urls)
	if err != nil && !noteStopped(cmd, err) {
		return nil, err
	}

	return findings, nil
}

// runRound is one engine run under one budget. A zero budget has no limit.
func runRound(
	ctx context.Context, eng *attack.Engine, urls []string, budget time.Duration, b *attackBudget,
) ([]model.Finding, error) {
	if budget <= 0 {
		return eng.Run(ctx, urls)
	}

	roundCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	start := time.Now()
	findings, err := eng.Run(roundCtx, urls)

	// Zero means unlimited, so a round used up to the last moment keeps a
	// sliver instead.
	b.left[0] = max(budget-time.Since(start), time.Nanosecond)

	return findings, err
}
