package store

import (
	"testing"
	"time"

	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

func TestReportPredecessorStopEvidence(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		name                string
		status              session.Status
		requested, finished *time.Time
		reason              *string
		ready               bool
	}{
		{"completed", session.Completed, nil, &now, nil, true},
		{"failed", session.Failed, nil, &now, nil, true},
		{"failed_with_pending_stop", session.Failed, &now, &now, new("run_timeout"), false},
		{"user_cancelled", session.Cancelled, &now, &now, new("user_request"), false},
		{"reason_missing", session.Cancelled, &now, &now, nil, false},
		{"unknown_reason", session.Cancelled, &now, &now, new("timeout"), false},
		{"stop_request_missing", session.Cancelled, nil, &now, new("token_limit"), false},
		{"finish_missing", session.Cancelled, &now, nil, new("run_timeout"), false},
		{"still_stopping", session.Cancelling, &now, nil, new("run_timeout"), false},
		{"timeout", session.Cancelled, &now, &now, new("run_timeout"), true},
		{"budget", session.Cancelled, &now, &now, new("token_limit"), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			row := db.ReportInvocationRunRow{Status: tt.status, CancelRequestedAt: tt.requested, FinishedAt: tt.finished, StopReason: tt.reason}
			if got := reportStageFinished(row); got != tt.ready {
				t.Errorf("ready = %v, want %v", got, tt.ready)
			}
		})
	}
}

func TestReportCompletedAtLimit(t *testing.T) {
	requested := time.Now()
	finished := requested.Add(2 * time.Second)
	for _, tc := range []struct {
		name      string
		agent     *session.Status
		reason    *string
		method    *string
		requested *time.Time
		finished  *time.Time
		ready     bool
	}{
		{"timeout", new(session.Completed), new("run_timeout"), nil, &requested, &finished, true},
		{"budget_at_finish", new(session.Completed), new("token_limit"), nil, &finished, &finished, true},
		{"user_stop", new(session.Completed), new("user_request"), nil, &requested, &finished, false},
		{"unknown_reason", new(session.Completed), new("timeout"), nil, &requested, &finished, false},
		{"reason_missing", new(session.Completed), nil, nil, &requested, &finished, false},
		{"agent_failed", new(session.Failed), new("run_timeout"), nil, &requested, &finished, false},
		{"agent_unknown", nil, new("run_timeout"), nil, &requested, &finished, false},
		{"stop_applied", new(session.Completed), new("run_timeout"), new("graceful"), &requested, &finished, false},
		{"request_missing", new(session.Completed), new("run_timeout"), nil, nil, &finished, false},
		{"finish_missing", new(session.Completed), new("run_timeout"), nil, &requested, nil, false},
		{"finish_before_request", new(session.Completed), new("run_timeout"), nil, &finished, &requested, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := db.ReportInvocationRunRow{
				Status: session.Completed, AgentStatus: tc.agent, StopReason: tc.reason, StopMethod: tc.method,
				CancelRequestedAt: tc.requested, FinishedAt: tc.finished,
			}
			if got := reportStageFinished(row); got != tc.ready {
				t.Errorf("ready = %v, want %v", got, tc.ready)
			}
		})
	}
}
