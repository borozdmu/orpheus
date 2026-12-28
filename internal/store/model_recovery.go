package store

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// Retain observations on the start receipt across reconnects and shorter snapshots.
type modelStartReceipt struct {
	Model            *session.ModelSelection `json:"model,omitzero"`
	TurnID           string                  `json:"turn_id"`
	UncertainHistory bool                    `json:"uncertain_history,omitzero"`
	EmptyOnCancel    bool                    `json:"empty_on_cancel,omitzero"`
}

func (r *RunRecord) userCancelled() bool {
	return r.CancelRequestedAt != nil && r.StopReason != nil && *r.StopReason == "user_request"
}

func confirmedContinuation(start *Operation, turnID string) (modelStartReceipt, bool) {
	var receipt modelStartReceipt
	ok := start != nil && start.MessageID == nil && start.Status == "confirmed" &&
		json.Unmarshal(start.Result, &receipt) == nil && !receipt.UncertainHistory &&
		turnID != "" && receipt.TurnID == turnID
	return receipt, ok
}

// A confirmed empty continuation is only the model's observation. Keep it on
// the same start receipt across restarts until after_run supplies the inventory.
func cancelEmptyTurn(ctx context.Context, tx pgx.Tx, r *RunRecord, start *Operation, turn harness.Turn, afterRun bool) (bool, error) {
	receipt, ok := confirmedContinuation(start, turn.NativeID)
	if !ok || !modelRecoveryTurn(turn) {
		return false, nil
	}
	if !afterRun {
		return db.New(tx).ModelOutputEmpty(ctx, r.ID)
	}
	receipt.EmptyOnCancel = true
	var err error
	start.Result, err = json.Marshal(receipt)
	return false, err
}

func (s *Store) cancelAfterInventory(ctx context.Context, tx pgx.Tx, r *RunRecord) (bool, error) {
	q := db.New(tx)
	start, err := q.FindOperation(ctx, db.FindOperationParams{SessionID: r.SessionID, RunID: &r.ID, Kind: "start"})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if r.NativeTurnID == nil {
		return false, nil
	}
	receipt, ok := confirmedContinuation(&start, *r.NativeTurnID)
	if !ok || !receipt.EmptyOnCancel {
		return false, nil
	}
	h, err := q.GetHookExecution(ctx, db.GetHookExecutionParams{RunID: r.ID, Name: "after_run"})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !s.emptyInventory(r, h) {
		return false, nil
	}
	return q.ModelOutputEmpty(ctx, r.ID)
}

// Only a complete, explicitly empty inventory for this run proves absence.
func (s *Store) emptyInventory(r *RunRecord, h HookExecution) bool {
	var output struct{ Type, Text string }
	if h.SessionID != r.SessionID || h.RunID != r.ID || h.Status != "completed" || h.OutputCompleteness != "complete" ||
		json.Unmarshal(h.Output, &output) != nil || output.Type != "text" {
		return false
	}
	if slices.Contains(r.EnvNames, "ORPHEUS_TELEGRAM_FILES") {
		return h.ExitCode != nil && *h.ExitCode == 0 && h.TruncationReason == nil && h.Error == nil &&
			s.emptyTelegramInventory(r, output.Text)
	}
	var inventory struct {
		Schema    int
		Stage     string
		SessionID string `json:"session_id"`
		RunID     string `json:"run_id"`
		Files     []json.RawMessage
		Errors    []json.RawMessage
	}
	return json.Unmarshal([]byte(output.Text), &inventory) == nil && inventory.Schema == 1 && inventory.Stage == "ready" &&
		inventory.SessionID == r.SessionID.String() && inventory.RunID == r.ID.String() &&
		inventory.Files != nil && len(inventory.Files) == 0 && len(inventory.Errors) == 0
}

// Telegram v1 identifies the file job and run. The hook identifies the session.
// Check it against the original environment bound to this session and run.
// A compact v2 receipt or a missing array cannot establish an empty export.
func (s *Store) emptyTelegramInventory(r *RunRecord, text string) bool {
	var out struct {
		Schema    int               `json:"schema"`
		JobID     string            `json:"job_id"`
		RunID     string            `json:"run_id"`
		Artifacts []json.RawMessage `json:"artifacts"`
		Errors    []string          `json:"errors"`
	}
	if jsonv2.Unmarshal([]byte(text), &out, jsonv2.RejectUnknownMembers(true)) != nil ||
		out.Schema != 1 || out.RunID != r.ID.String() || out.Artifacts == nil || len(out.Artifacts) != 0 ||
		out.Errors == nil || len(out.Errors) != 0 {
		return false
	}
	env, err := s.Cipher.DecryptRun(r.SessionID, r.ID, r.EnvCiphertext)
	var request struct {
		Schema int       `json:"schema"`
		JobID  uuid.UUID `json:"job_id"`
	}
	return err == nil && jsonv2.Unmarshal([]byte(env["ORPHEUS_TELEGRAM_FILES"]), &request) == nil &&
		request.Schema == 1 && request.JobID != uuid.Nil && request.JobID.String() == out.JobID
}

// A continuation is a native start in the original thread, with no second
// user message, new assignment or execution deadline.
type ModelContinuation struct {
	Operation Operation
	Model     session.ModelSelection
}

func continuationText(id uuid.UUID) string {
	return "Заверши текущий ответ в этом же диалоге. Дай один полный итог с учётом уже полученных результатов. Не повторяй выполненные действия. Служебный номер продолжения " + id.String()
}

func (c ModelContinuation) Text() string { return continuationText(c.Operation.ID) }

func ModelRecoveryCandidate(snapshot harness.Snapshot) bool {
	if snapshot.UnverifiedThread || len(snapshot.Turns) == 0 {
		return false
	}
	return modelRecoveryTurn(snapshot.Turns[len(snapshot.Turns)-1])
}

func modelRecoveryTurn(t harness.Turn) bool {
	if t.UncertainHistory || t.NativeID == "" {
		return false
	}
	switch t.Status {
	case session.Completed:
		if t.ErrorCode != "" {
			return false
		}
	case session.Failed:
		if t.ModelFailure != harness.ModelTransient && t.ModelFailure != harness.ModelUnavailable {
			return false
		}
	default:
		return false
	}
	user := false
	for _, item := range t.Items {
		switch item.Type {
		case "user":
			user = true
		case "assistant":
			if (item.Kind == nil || *item.Kind != "progress") && strings.TrimSpace(item.Text) != "" {
				return false
			}
		default:
			// A file, a completed operation or an unknown outcome is not an empty turn.
			return false
		}
	}
	return user
}

func (s *Store) continuation(ctx context.Context, tx pgx.Tx, r *SessionRecord, snapshot harness.Snapshot) (*ModelContinuation, error) {
	last := len(snapshot.Turns) - 1
	t := snapshot.Turns[last]
	run, err := ActiveRun(ctx, tx, r.ID)
	if err != nil || run == nil || run.ExecutionStartedAt == nil || run.CancelRequestedAt != nil || run.AgentStatus != nil {
		return nil, err
	}
	state, err := s.credentials(ctx, tx, r.ID, run.ID)
	if err != nil || !state.ContinuousRun() || state.Expired(time.Now()) {
		return nil, err
	}
	if run.NativeTurnID == nil && run.Status == session.Starting {
		// The first observation after losing turn/start can already be
		// terminal. Match the receipt by the normal unique-input rule before
		// projecting that outcome. Never resubmit the original prompt.
		receipt := snapshot
		receipt.Turns = slices.Clone(snapshot.Turns)
		receipt.Turns[last].Status = session.Running
		receipt.Turns[last].Items = slices.DeleteFunc(slices.Clone(t.Items), func(i harness.Item) bool { return i.Type != "user" })
		if err := Reconcile(ctx, tx, r, receipt); err != nil {
			return nil, err
		}
		run, err = ActiveRun(ctx, tx, r.ID)
	}
	if err != nil || run == nil || run.Status != session.Running || run.NativeTurnID == nil || *run.NativeTurnID != t.NativeID {
		return nil, err
	}
	q := db.New(tx)
	raw, err := q.RecoverableModelStart(ctx, db.RecoverableModelStartParams{SessionID: r.ID, RunID: &run.ID, TurnID: t.NativeID})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// An explicit rejection before turn creation can have selected a compatible
	// model. Use the actual receipt even after reconnecting to the same run.
	var start modelStartReceipt
	if err := json.Unmarshal(raw, &start); err != nil {
		return nil, err
	}
	if start.UncertainHistory {
		return nil, nil
	}
	if start.Model == nil {
		start.Model, err = runModel(ctx, tx, run.ID)
		if err != nil {
			return nil, err
		}
	}
	agent := r.Configuration.Public.Agent
	selected := session.ModelSelection{Profile: agent.Profile, Model: agent.Model, Effort: agent.Codex.Effort}
	if start.Model != nil {
		selected = *start.Model
	}
	if t.ModelFailure == harness.ModelUnavailable {
		other := config.FallbackModel(s.Profiles, r.Configuration, selected)
		if other == nil {
			return nil, nil
		}
		selected = *other
	}
	params, err := json.Marshal(struct {
		PreviousTurns []string               `json:"previous_turns"`
		Model         session.ModelSelection `json:"model"`
	}{[]string{t.NativeID}, selected})
	if err != nil {
		return nil, err
	}
	op, err := q.CreateOperation(ctx, db.CreateOperationParams{ID: uuid.New(), SessionID: r.ID, RunID: &run.ID, Kind: "start", Parameters: params})
	if err != nil {
		return nil, err
	}
	return &ModelContinuation{Operation: op, Model: selected}, nil
}

// ObserveModel commits the old turn's usage, its partial output and the send
// boundary atomically. Rollback makes the same snapshot safe to process again.
func (s *Store) ObserveModel(ctx context.Context, tx pgx.Tx, r *SessionRecord, snapshot harness.Snapshot, outputClear bool) (*ModelContinuation, error) {
	var next *ModelContinuation
	last := len(snapshot.Turns) - 1
	if outputClear && r.ThreadID != nil && ModelRecoveryCandidate(snapshot) {
		var err error
		next, err = s.continuation(ctx, tx, r, snapshot)
		if err != nil {
			return nil, err
		}
	}
	if next != nil {
		snapshot.Turns = slices.Clone(snapshot.Turns)
		t := &snapshot.Turns[last]
		t.Status = session.Running
		t.Items = slices.Clone(t.Items)
		for i, item := range t.Items {
			if item.Type == "assistant" {
				t.Items[i].Kind = new("progress")
				if strings.TrimSpace(item.Text) == "" {
					t.Items[i].Text = ""
				}
			}
		}
	}
	if err := Reconcile(ctx, tx, r, snapshot); err != nil {
		return nil, err
	}
	if err := s.ApplyUsage(ctx, tx, r, snapshot.Usage); err != nil || next == nil {
		return nil, err
	}
	run, err := GetRun(ctx, tx, r.ID, *next.Operation.RunID)
	if err != nil {
		return nil, err
	}
	// A lost acknowledgement must be reconciled by the unique continuation
	// marker, never by the old user's text or a new turn ID alone.
	run.NativeTurnID = nil
	run.Observation = new("uncertain")
	if err := PublishRun(ctx, tx, r, &run); err != nil {
		return nil, err
	}
	next.Operation.Status = "sending"
	next.Operation.AttemptedAt = new(time.Now().UTC())
	return next, SaveOperation(ctx, tx, &next.Operation)
}
