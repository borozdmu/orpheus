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
