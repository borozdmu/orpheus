//go:build integration

package worker

import (
	"errors"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/harness"
)

func TestAssignmentJournalStaleIntent(t *testing.T) {
	for _, kind := range []string{"launch", "start", "steer"} {
		for _, outcome := range []string{"confirmed", "uncertain", "sending"} {
			t.Run(kind+"/"+outcome, func(t *testing.T) {
				ctx := t.Context()
				s, box, a, first := setup(t)
				mid := &a.MessageID
				if kind == "launch" {
					mid = nil
				}
				stale, err := first.operation(ctx, kind, &a.RunID, mid, nil)
				if err != nil {
					t.Fatal(err)
				}
				calls := 0
				call := func() (operationResult, error) {
					calls++
					if outcome == "uncertain" {
						return operationResult{}, harness.ErrUncertain
					}
					return operationResult{PID: 314}, nil
				}
				if outcome == "sending" {
					err = first.opStatus(ctx, stale.ID, "sending", nil)
				} else {
					_, err = first.invoke(ctx, stale, call)
				}
				if outcome == "uncertain" && !errors.Is(err, harness.ErrUncertain) || outcome != "uncertain" && err != nil {
					t.Fatal(err)
				}
				first.Disconnect()
				next := executor(a.SessionID, s, box)
				t.Cleanup(next.Disconnect)
				before := calls
				reply, err := next.invoke(ctx, stale, call)
				if calls != before {
					t.Fatal("duplicate external action after restart")
				}
				if outcome == "confirmed" {
					if err != nil || reply.PID != 314 {
						t.Fatal("lost confirmed result", err)
					}
				} else if !errors.Is(err, harness.ErrUncertain) {
					t.Fatal("unknown operation was not held", err)
				}
				current, err := s.GetOperation(ctx, stale.ID)
				if err != nil || current.Status != outcome {
					t.Fatal("receipt changed", err)
				}
			})
		}
	}
}

func TestAssignmentJournalInFlight(t *testing.T) {
	ctx := t.Context()
	s, box, a, first := setup(t)
	o, err := first.operation(ctx, "start", &a.RunID, &a.MessageID, nil)
	if err != nil {
		t.Fatal(err)
	}
	second := executor(a.SessionID, s, box)
	t.Cleanup(second.Disconnect)
	duplicate := false
	// While the first external call awaits a response, another executor has
	// the same pending snapshot. Only the durable receipt can arbitrate.
	reply, err := first.invoke(ctx, o, func() (operationResult, error) {
		_, other := second.invoke(ctx, o, func() (operationResult, error) {
			duplicate = true
			return operationResult{}, nil
		})
		if !errors.Is(other, harness.ErrUncertain) {
			t.Fatal("in-flight request did not require reconciliation", other)
		}
		return operationResult{TurnID: "saved"}, nil
	})
	if err != nil || duplicate || reply.TurnID != "saved" {
		t.Fatal("lost or duplicated turn", err)
	}
	stored, err := s.GetOperation(ctx, o.ID)
	if err != nil {
		t.Fatal(err)
	}
	r := assignmentRecovery(*stored)
	if r.Version != 1 || r.ConversationID != a.SessionID || r.RequestID != o.ID || r.State != "confirmed" || r.NextStep != "reuse" {
		t.Fatal("wrong recovery decision")
	}
}
