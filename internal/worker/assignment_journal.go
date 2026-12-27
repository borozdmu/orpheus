package worker

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/internal/store"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// Project the Work/Orpheus recovery record from the durable operation. The
// session scopes its message, assignment, inputs and result. IDs are local
// references, never authorization to read another session or a file.
type assignmentState struct {
	Version        int       `json:"version"`
	ConversationID uuid.UUID `json:"conversation_id"`
	RequestID      uuid.UUID `json:"request_id"`
	State          string    `json:"state"`
	NextStep       string    `json:"next_step"`
}

func assignmentRecovery(o store.Operation) assignmentState {
	r := assignmentState{Version: 1, ConversationID: o.SessionID, RequestID: o.ID, State: "unknown", NextStep: "reconcile"}
	switch {
	case o.Status == "confirmed":
		r.State, r.NextStep = "confirmed", "reuse"
	case o.Status == "pending" && o.AttemptedAt == nil && o.AbandonedAt == nil:
		r.State, r.NextStep = "pending", "dispatch"
	}
	return r
}

// Return the state observed under the session lock, before the transition.
// Repeatable maintenance operations such as lease renewal use their existing
// lifecycle. Launch, start and steer are claimed once.
func (e *Executor) beginOperation(ctx context.Context, id uuid.UUID, once bool) (store.Operation, error) {
	var before store.Operation
	err := e.Store.Mutate(ctx, e.ID, false, func(tx pgx.Tx, _ *store.SessionRecord) error {
		o, err := db.New(tx).GetSessionOperation(ctx, db.GetSessionOperationParams{ID: id, SessionID: e.ID})
		if err != nil {
			return err
		}
		before = o
		if once && assignmentRecovery(o).NextStep != "dispatch" {
			return nil
		}
		if (once || o.Kind == "launch") && o.RunID != nil {
			run, err := store.GetRun(ctx, tx, e.ID, *o.RunID)
			if err != nil {
				return err
			}
			if run.Status.Terminal() || run.CancelRequestedAt != nil {
				return errProvisionWait
			}
		}
		o.Status = "sending"
		if o.AttemptedAt == nil {
			o.AttemptedAt = new(time.Now().UTC())
		}
		return store.SaveOperation(ctx, tx, &o)
	})
	return before, err
}
