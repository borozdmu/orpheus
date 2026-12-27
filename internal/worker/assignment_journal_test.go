//go:build integration

package worker

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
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

type delayedStart struct {
	late error
	*fakeDriver
	seen func()
}

func (d delayedStart) Start(ctx context.Context, a session.AgentConfiguration, id string, texts []string) (string, error) {
	_, err := d.fakeDriver.Start(ctx, a, id, texts)
	if err != nil {
		return "", err
	}
	d.seen()
	return "", d.late
}

func TestAssignmentJournalLateAcknowledgement(t *testing.T) {
	for name, late := range map[string]error{"timeout": harness.ErrUncertain, "reject": harness.ErrRejected} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s, r, a, e := setup(t)
			var opID uuid.UUID
			e.NewDriver = func(harness.Sandbox) harness.Driver {
				return delayedStart{late, &fakeDriver{r: r}, func() {
					next := executor(a.SessionID, s, r)
					defer next.Disconnect()
					tick(t, next)
					saved, err := s.LatestAttempt(ctx, a.SessionID, "start")
					if err != nil || saved == nil || saved.Status != "confirmed" {
						t.Fatal("not confirmed by worker 2", err)
					}
					opID = saved.ID
				}}
			}
			err := e.Tick(ctx)
			if err != nil && !errors.Is(err, harness.ErrUncertain) && !errors.Is(err, harness.ErrRejected) {
				t.Fatal(err)
			}
			o, err := s.GetOperation(ctx, opID)
			if err != nil || o == nil {
				t.Fatal(err)
			}
			m, err := store.GetMessage(ctx, s.Pool, a.MessageID)
			if err != nil {
				t.Fatal(err)
			}
			if o.Status != "confirmed" || m.DeliveryStatus == nil || *m.DeliveryStatus != "delivered" || r.starts != 1 {
				t.Error("lost confirmation after late response")
			}
		})
	}
}
