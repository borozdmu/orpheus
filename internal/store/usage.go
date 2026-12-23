package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

func BudgetExhausted(record SessionRecord) bool {
	return record.TotalTokens >= record.Configuration.Public.Limits.MaxSessionTokens
}

// EnforceTokenBudget runs under the session lock, including immediately before
// dispatch. It preserves an earlier cancellation and a confirmed agent result.
func (s *Store) EnforceTokenBudget(ctx context.Context, tx pgx.Tx, record *SessionRecord, run *RunRecord) error {
	if !BudgetExhausted(*record) || run.Status.Terminal() || run.AgentStatus != nil || run.Status == session.Finalizing || run.CancelRequestedAt != nil {
		return nil
	}
	// A signed continuous assignment already renews on the same invocation.
	// Crossing a usage window must not interrupt that turn or replay its tools.
	// Read the committed decision inside this transaction, never a request flag.
	state, err := s.credentials(ctx, tx, record.ID, run.ID)
	if err != nil {
		return err
	}
	if state.ContinuousRun() {
		return nil
	}
	run.CancelRequestedAt = new(time.Now().UTC())
	run.StopReason = new("token_limit")
	run.Status = session.Cancelling
	return PublishRun(ctx, tx, record, run)
}

// ApplyUsage follows Reconcile in the same transaction: a completed turn wins
// over a newly observed cap. Reports are replayable after a failed commit.
func (s *Store) ApplyUsage(ctx context.Context, tx pgx.Tx, record *SessionRecord, reports []harness.UsageReport) error {
	if record.ThreadID == nil || len(reports) == 0 {
		return nil
	}
	reports = sanitizeUsageReports(reports)
	ids := make([]string, 0, len(reports))
	for _, report := range reports {
		if report.ContextID == *record.ThreadID {
			ids = append(ids, report.TurnID)
		}
	}
	rows, err := db.New(tx).RunsByNativeIDs(ctx, db.RunsByNativeIDsParams{SessionID: record.ID, TurnIds: ids})
	if err != nil {
		return err
	}
	// Both turn IDs share one accumulator. A late report cannot confirm an
	// uncertain continuation or replace its current native turn.
	runs := make([]RunRecord, len(rows))
	byTurn := make(map[string]*RunRecord, len(rows))
	for i, row := range rows {
		runs[i], _ = runRecord(row.Run, nil)
		if runs[i].NativeTurnID != nil {
			byTurn[*runs[i].NativeTurnID] = &runs[i]
		}
		if row.PreviousTurnID != "" {
			byTurn[row.PreviousTurnID] = &runs[i]
		}
	}
	changed := make(map[*RunRecord]bool, len(runs))
	for _, report := range reports {
		run := byTurn[report.TurnID]
		usage := report.Total
		if report.ContextID != *record.ThreadID || run == nil || usage.InputTokens < 0 || usage.OutputTokens < 0 || usage.TotalTokens < 0 {
			continue
		}
		before := run.Usage
		// Each aggregate only grows to the reported maximum. Run totals cannot
		// overflow: their sum is bounded by the session's int64 counters.
		for _, c := range []struct {
			reported    int64
			saved, used *int64
		}{
			{usage.InputTokens, &record.InputTokens, &run.Usage.InputTokens},
			{usage.OutputTokens, &record.OutputTokens, &run.Usage.OutputTokens},
			{usage.TotalTokens, &record.TotalTokens, &run.Usage.TotalTokens},
		} {
			delta := max(c.reported-*c.saved, 0)
			*c.saved += delta
			*c.used += delta
		}
		applyUsageBreakdown(report.CachedInputTokens, &record.CachedInputNativeTotal, &record.CachedInputTokens, &run.Usage.CachedInputTokens)
		applyUsageBreakdown(report.ReasoningOutputTokens, &record.ReasoningOutputNativeTotal, &record.ReasoningOutputTokens, &run.Usage.ReasoningOutputTokens)
		if run.Usage != before {
			changed[run] = true
		}
	}
	for i := range runs {
		if changed[&runs[i]] {
			if err := PublishRun(ctx, tx, record, &runs[i]); err != nil {
				return err
			}
		}
	}
	active, err := ActiveRun(ctx, tx, record.ID)
	if err != nil || active == nil {
		return err
	}
	return s.EnforceTokenBudget(ctx, tx, record, active)
}

func applyUsageBreakdown(reported *int64, nativeTotal **int64, sessionUsed, runUsed *int64) {
	if reported == nil {
		return
	}
	if *nativeTotal == nil {
		*nativeTotal = new(*reported)
		return
	}
	if *reported <= **nativeTotal {
		return
	}
	delta := *reported - **nativeTotal
	*nativeTotal = new(*reported)
	*sessionUsed += delta
	*runUsed += delta
}
