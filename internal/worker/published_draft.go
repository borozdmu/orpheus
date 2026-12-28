package worker

import (
	"context"
	"encoding/json"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

// The marker selects the compatible installer, never a permission. Only a
// pending first before_run may consume the transient operation-local file.
func (e *Executor) preparePublishedDraft(ctx context.Context, record store.SessionRecord, run store.RunRecord) error {
	if !draftRun(&run, record.ID, run.ID) || record.Namespace == nil || !strings.HasPrefix(*record.Namespace, "mattermost/") || record.Workspace == nil || !config.PublishedDraftInstaller(record.Configuration.Public) {
		return nil
	}
	h, err := e.Store.Hook(ctx, run.ID, "before_run")
	if err != nil || h == nil || h.Status != "pending" || h.RunID != run.ID || h.SessionID != record.ID || h.ID == uuid.Nil {
		return err
	}
	state, err := e.Store.ServiceCredentials(ctx, record.ID, run.ID)
	if err != nil {
		return err
	}
	current := func() bool {
		_, active, err := e.read(ctx)
		return err == nil && ctx.Err() == nil && draftRun(active, record.ID, run.ID)
	}
	return stagePublishedDraft(ctx, e.Store.CredentialClient, state, record.ID, run.ID, hookDir(record, h.ID), current, e.sandbox)
}

func draftRun(r *store.RunRecord, sid, rid uuid.UUID) bool {
	return r != nil && r.ID == rid && r.SessionID == sid && r.Number == 1 && r.Status == session.Starting &&
		r.ExecutionStartedAt == nil && r.FinishedAt == nil && r.CancelRequestedAt == nil && (r.DeadlineAt == nil || time.Now().Before(*r.DeadlineAt))
}

func stagePublishedDraft(ctx context.Context, c servicecredentials.Client, state servicecredentials.State, sid, rid uuid.UUID, dir string, current func() bool, box harness.Sandbox) error {
	target := path.Join(dir, "previous.json")
	reference := path.Join(dir, "continuation.json")
	// A crash before launch can leave a pending operation. Never use its old authorization.
	clear := "rm -f -- " + harness.Quote(target) + " " + harness.Quote(reference)
	if _, err := box.Run(ctx, "umask 077 && mkdir -p "+harness.Quote(dir)+" && "+clear); err != nil {
		return err
	}
	draft := c.PublishedDraft(ctx, state, sid, rid, current)
	if draft == nil {
		return nil
	}
	write := func(file string, value any) error {
		body, err := json.Marshal(value)
		if err != nil || !current() {
			return err
		}
		return box.Write(ctx, file, body)
	}
	var err error
	if len(draft.Continuation) > 0 {
		err = write(reference, map[string]any{"session": sid, "run": rid, "selection": draft.Continuation})
		draft.Continuation = nil
	}
	if err == nil && draft.Size > 0 {
		err = write(target, draft)
	}
	if err != nil || !current() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		if _, failure := box.Run(cleanup, clear); failure != nil {
			return failure
		}
	}
	return err
}
