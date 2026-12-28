package worker

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func TestPublishedDraftRunScope(t *testing.T) {
	sid, rid := uuid.New(), uuid.New()
	run := store.RunRecord{Run: session.Run{ID: rid, SessionID: sid, Number: 1, Status: session.Starting}}
	if !draftRun(&run, sid, rid) {
		t.Fatal("first preparation refused")
	}
	if draftRun(nil, sid, rid) || draftRun(&run, uuid.New(), rid) || draftRun(&run, sid, uuid.New()) {
		t.Fatal("unbound activation")
	}
	for _, edit := range []func(*store.RunRecord){
		func(r *store.RunRecord) { r.CancelRequestedAt = new(time.Now()) },
		func(r *store.RunRecord) { r.ExecutionStartedAt = new(time.Now()) },
		func(r *store.RunRecord) { r.FinishedAt = new(time.Now()) },
		func(r *store.RunRecord) { r.DeadlineAt = new(time.Now().Add(-time.Minute)) },
		func(r *store.RunRecord) { r.Number++ },
		func(r *store.RunRecord) { r.Status = session.Cancelling },
	} {
		other := run
		edit(&other)
		if draftRun(&other, sid, rid) {
			t.Fatal("late transfer")
		}
	}
}
