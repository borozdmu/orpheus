package worker

import (
	"time"

	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store"
)

// Compute once at the first dispatch. Renewal and worker recovery must keep the
// persisted deadline, even when a renewed lease would allow more execution.
func executionDeadline(now time.Time, timeout int, credentials servicecredentials.State, settings config.Settings, reply *store.ReplyLaunch) time.Time {
	deadline := now.Add(time.Duration(timeout) * time.Second)
	limit := func(absolute time.Time) {
		// Honor the full configured cancellation window. Subtract separately to
		// avoid duration overflow; an exhausted window must prevent dispatch.
		bound := absolute.Add(-max(settings.CancelGrace, 0)).Add(-max(settings.WorkerPoll, 0))
		if bound.Before(deadline) {
			deadline = bound
		}
	}
	for _, entry := range credentials.Entries {
		if !entry.Grant.RunExpiresAt.IsZero() {
			limit(entry.Grant.RunExpiresAt)
		}
	}
	// The public route has no grant. Both routes require isolation until stop.
	if reply != nil {
		limit(time.Unix(reply.Isolation.Until, 0).UTC())
	}
	return deadline
}

func replyTimedOut(run store.RunRecord, now time.Time) bool {
	return run.ExecutionStartedAt != nil && (run.DeadlineAt == nil || !now.Before(*run.DeadlineAt))
}
