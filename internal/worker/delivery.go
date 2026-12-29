package worker

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/skills"
	"github.com/orpheus-agents/orpheus/internal/store"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

type deliveryParams struct {
	Reply         *store.ReplyLaunch `json:"reply,omitempty"`
	ThreadID      *string            `json:"thread_id"`
	TurnID        *string            `json:"turn_id"`
	PreviousTurns []string           `json:"previous_turns"`
	PreviousItems []string           `json:"previous_items"`
}

// Operation can return a pending start from before a restart. Never
// substitute a new thread, history or isolation interval for the saved one.
func (p deliveryParams) matchesStart(raw []byte) bool {
	var saved deliveryParams
	return json.Unmarshal(raw, &saved) == nil && reflect.DeepEqual(saved, p)
}

func (e *Executor) send(ctx context.Context, record store.SessionRecord, run store.RunRecord) error {
	messages, err := store.Messages(ctx, e.Store.Pool, run.ID)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(messages, func(m store.MessageRecord) bool {
		return m.Role == "user" && m.DeliveryStatus != nil && slices.Contains([]string{"pending", "sending", "uncertain"}, *m.DeliveryStatus)
	})
	if index < 0 {
		return nil
	}
	message := messages[index]
	kind := "steer"
	batch := []store.MessageRecord{message}
	if run.NativeTurnID == nil {
		kind = "start"
		batch = nil
		for _, candidate := range messages {
			if candidate.Role == "user" && candidate.DeliveryNumber != nil {
				batch = append(batch, candidate)
			}
		}
		message = batch[len(batch)-1]
	}
	params := deliveryParams{ThreadID: record.ThreadID, TurnID: run.NativeTurnID, PreviousTurns: []string{}, PreviousItems: []string{}}
	for _, turn := range e.snapshot.Turns {
		params.PreviousTurns = append(params.PreviousTurns, turn.NativeID)
		if run.NativeTurnID != nil && turn.NativeID == *run.NativeTurnID {
			for _, item := range turn.Items {
				params.PreviousItems = append(params.PreviousItems, item.NativeID)
			}
		}
	}
	agent := record.Configuration.Public.Agent
	if e.replyMode != "" && (kind != "start" || run.ExecutionStartedAt != nil) {
		return harness.ErrUncertain
	}
	if kind == "start" {
		if run.ExecutionStartedAt == nil && e.replyMode == "" {
			if err := e.reloadSkills(ctx, record); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return e.finishPreparationError(ctx, run, "before_run", hookProblem("before_run", "hook_failed", "The skill catalog could not be refreshed."))
			}
		}
		selected, err := e.Store.RunModel(ctx, run.ID)
		if err != nil {
			return err
		}
		if selected != nil {
			if e.replyMode != "" {
				return harness.ErrRejected
			}
			agent.Model, agent.Codex.Effort = selected.Model, selected.Effort
		}
	}
	var credentials servicecredentials.State
	if e.replyMode != "" {
		credentials, err = e.Store.ServiceCredentials(ctx, e.ID, run.ID)
		if err != nil {
			return err
		}
		params.Reply, err = e.Store.PrepareReplyTurn(ctx, record, run, credentials, agent, messages, len(e.snapshot.Turns) == 0 && !e.snapshot.UnverifiedThread)
		if err != nil {
			return err
		}
		if params.Reply == nil {
			return harness.ErrRejected
		}
	}
	o, err := e.operation(ctx, kind, &run.ID, &message.ID, params)
	if err != nil {
		return err
	}
	if o.Status == "sending" || o.Status == "uncertain" {
		return e.observation(ctx, "uncertain")
	}
	if o.Status == "confirmed" {
		return nil
	}
	if params.Reply != nil && !params.matchesStart(o.Parameters) {
		return harness.ErrRejected
	}
	if kind == "start" && run.ExecutionStartedAt == nil && e.replyMode == "" {
		credentials, err = e.Store.ServiceCredentials(ctx, e.ID, run.ID)
		if err != nil {
			return err
		}
		if credentials.Expired(time.Now()) {
			return e.expireCredentials(ctx, record, run, credentials, leaseExpired)
		}
	}
	send := false
	var deadline time.Time
	// Persist the original deadline and delivery attempt before external I/O.
	// A concurrent cancellation observed here prevents any external dispatch.
	err = e.Store.Mutate(ctx, e.ID, false, func(tx pgx.Tx, r *store.SessionRecord) error {
		current, err := store.GetRun(ctx, tx, e.ID, run.ID)
		if err != nil {
			return err
		}
		if current.CancelRequestedAt != nil || current.Status.Terminal() {
			return nil
		}
		if store.BudgetExhausted(*r) {
			if err := e.Store.EnforceTokenBudget(ctx, tx, r, &current); err != nil || current.CancelRequestedAt != nil {
				return err
			}
		}
		if params.Reply != nil && current.ExecutionStartedAt != nil {
			return nil
		}
		if kind == "start" && current.ExecutionStartedAt == nil {
			now := time.Now().UTC()
			if !credentials.ContinuousRun() {
				deadline = executionDeadline(now, record.Configuration.Public.Limits.RunTimeoutSeconds, credentials, e.Store.Settings, params.Reply)
				current.DeadlineAt = &deadline
				if !now.Before(deadline) {
					current.CancelRequestedAt = &now
					current.StopReason = new("run_timeout")
					current.Status = session.Cancelling
					return store.PublishRun(ctx, tx, r, &current)
				}
			}
			current.ExecutionStartedAt = &now
			current.Phase = new("agent")
			if err := store.PublishRun(ctx, tx, r, &current); err != nil {
				return err
			}
		}
		for _, input := range batch {
			m, err := store.GetMessage(ctx, tx, input.ID)
			if err != nil {
				return err
			}
			m.DeliveryStatus = new("sending")
			if err := store.PublishMessage(ctx, tx, r, &m); err != nil {
				return err
			}
		}
		send = true
		return nil
	})
	if err != nil || !send {
		return err
	}
	result, deliveryErr := e.invoke(ctx, o, func() (operationResult, error) {
		if kind == "start" {
			// Waiting for the operation lock can consume the remaining window.
			if now := time.Now(); params.Reply != nil && (!now.Before(deadline) || credentials.Expired(now)) {
				return operationResult{}, harness.ErrRejected
			}
			texts := make([]string, len(batch))
			for i, input := range batch {
				texts[i] = input.Text
			}
			return e.startModel(ctx, record, agent, texts, credentials, o)
		}
		return operationResult{}, e.driver.Steer(ctx, *record.ThreadID, *run.NativeTurnID, message.Text)
	})
	if deliveryErr != nil {
		problem := (*session.Error)(nil)
		status := "uncertain"
		confirmed := errors.Is(deliveryErr, harness.ErrRejected)
		if failure, ok := errors.AsType[*harness.ExecutionError](deliveryErr); ok {
			problem = &session.Error{Code: failure.Code, Message: failure.Message, Details: []session.Detail{}}
			confirmed = true
		}
		if confirmed {
			status = "rejected"
			if problem == nil {
				problem = &session.Error{Code: "run_finished_before_delivery", Message: "Harness no longer accepts this message.", Details: []session.Detail{}}
				if kind == "start" {
					problem.Code = "harness_failed"
					problem.Message = "Harness rejected the assignment."
				}
			}
		}
		if err := e.Store.Mutate(ctx, e.ID, false, func(tx pgx.Tx, r *store.SessionRecord) error {
			for _, input := range batch {
				m, err := store.GetMessage(ctx, tx, input.ID)
				if err != nil {
					return err
				}
				// Reconciliation can commit between invoke and this transaction.
				if m.DeliveryStatus != nil && *m.DeliveryStatus == "delivered" {
					continue
				}
				m.DeliveryStatus = &status
				m.Error = problem
				if err := store.PublishMessage(ctx, tx, r, &m); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if confirmed {
			if kind == "start" {
				return harness.Failure(problem.Code, problem.Message)
			}
			return nil
		}
		return deliveryErr
	}
	return e.Store.Mutate(ctx, e.ID, false, func(tx pgx.Tx, r *store.SessionRecord) error {
		current, err := store.GetRun(ctx, tx, e.ID, run.ID)
		if err != nil {
			return err
		}
		for _, input := range batch {
			m, err := store.GetMessage(ctx, tx, input.ID)
			if err != nil {
				return err
			}
			m.DeliveryStatus = new("delivered")
			if err := store.PublishMessage(ctx, tx, r, &m); err != nil {
				return err
			}
		}
		if kind == "start" {
			current.NativeTurnID = &result.TurnID
			if current.CancelRequestedAt == nil {
				current.Status = session.Running
			}
			current.Observation = new("attached")
			return store.PublishRun(ctx, tx, r, &current)
		}
		return nil
	})
}

func (e *Executor) reloadSkills(ctx context.Context, record store.SessionRecord) error {
	raw, err := e.Store.Profiles.SessionSkills(record.Namespace, record.Configuration.Public)
	if err != nil || raw == "" {
		return err
	}
	driver, ok := e.driver.(harness.SkillReloader)
	if !ok || record.Workspace == nil {
		return errors.New("skill reload unavailable")
	}
	files, err := skills.Parse(raw)
	if err != nil {
		return err
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	return driver.ReloadSkills(ctx, *record.Workspace, paths)
}
func (e *Executor) cancelRun(ctx context.Context, record store.SessionRecord, run store.RunRecord) error {
	if run.ExecutionStartedAt == nil {
		return e.Store.Mutate(ctx, e.ID, false, func(tx pgx.Tx, r *store.SessionRecord) error {
			current, err := store.GetRun(ctx, tx, e.ID, run.ID)
			if err != nil {
				return err
			}
			return store.Finish(ctx, tx, r, &current, session.Cancelled, nil, nil)
		})
	}
	o, err := e.operation(ctx, "cancel", &run.ID, nil, nil)
	if err != nil {
		return err
	}
	if run.CancelAttemptedAt == nil {
		if err := e.Store.Mutate(ctx, e.ID, false, func(tx pgx.Tx, r *store.SessionRecord) error {
			current, err := store.GetRun(ctx, tx, e.ID, run.ID)
			if err != nil {
				return err
			}
			current.CancelAttemptedAt = new(time.Now().UTC())
			return store.PublishRun(ctx, tx, r, &current)
		}); err != nil {
			return err
		}
	}
	if o.Status != "pending" || e.driver == nil || record.ThreadID == nil || run.NativeTurnID == nil {
		return nil
	}
	if err := e.opStatus(ctx, o.ID, "sending", nil); err != nil {
		return err
	}
	err = e.driver.Interrupt(ctx, *record.ThreadID, *run.NativeTurnID)
	if errors.Is(err, harness.ErrRejected) {
		return e.opStatus(ctx, o.ID, "confirmed", operationResult{Accepted: new(false)})
	}
	if err != nil {
		if saveErr := e.opStatus(ctx, o.ID, "uncertain", nil); saveErr != nil {
			return saveErr
		}
		return err
	}
	return e.opStatus(ctx, o.ID, "confirmed", nil)
}
func (e *Executor) forceStop(ctx context.Context, record store.SessionRecord, run store.RunRecord) error {
	processes, err := e.sandbox.Processes(ctx)
	if err != nil {
		return err
	}
	process := matching(processes, record.ProcessID, record.LaunchID)
	if process != nil {
		o, err := e.operation(ctx, "kill", &run.ID, nil, nil)
		if err != nil {
			return err
		}
		if err := e.opStatus(ctx, o.ID, "sending", nil); err != nil {
			return err
		}
		if err := e.sandbox.Kill(ctx, process.PID); err != nil {
			return err
		}
		if err := e.opStatus(ctx, o.ID, "confirmed", nil); err != nil {
			return err
		}
	}
	if e.driver != nil {
		if e.unregisterLimits != nil {
			e.unregisterLimits()
			e.unregisterLimits = nil
		}
		_ = e.driver.Close()
		e.driver = nil
	}
	if run.ExecutionStartedAt != nil && run.NativeTurnID == nil {
		messages, err := store.Messages(ctx, e.Store.Pool, run.ID)
		if err != nil {
			return err
		}
		initialInputs := 0
		for _, message := range messages {
			if message.Role == "user" && message.DeliveryNumber != nil {
				initialInputs++
			}
		}
		if initialInputs > 1 {
			return harness.Failure("context_lost", "The batched start outcome could not be confirmed before cancellation.")
		}
	}
	return nil
}

func (e *Executor) startModel(ctx context.Context, record store.SessionRecord, agent session.AgentConfiguration, texts []string, credentials servicecredentials.State, o store.Operation) (operationResult, error) {
	id, err := e.driver.Start(ctx, agent, *record.ThreadID, texts)
	refusal, ok := errors.AsType[*harness.ModelRejection](err)
	if !ok || (refusal.Failure != harness.ModelTransient && refusal.Failure != harness.ModelUnavailable) || !credentials.ContinuousRun() || credentials.Expired(time.Now()) {
		return operationResult{TurnID: id}, err
	}
	// Only turn/start was rejected. The rest of the batch is already
	// in the original thread and must not be injected a second time.
	selected := session.ModelSelection{Profile: agent.Profile, Model: agent.Model, Effort: agent.Codex.Effort}
	if refusal.Failure == harness.ModelUnavailable {
		other := config.FallbackModel(e.Store.Profiles, record.Configuration, selected)
		if other == nil {
			return operationResult{}, err
		}
		selected = *other
	}
	retry := false
	saveErr := e.Store.Mutate(ctx, e.ID, false, func(tx pgx.Tx, r *store.SessionRecord) error {
		active, err := store.GetRun(ctx, tx, e.ID, *o.RunID)
		if err != nil || active.Status.Terminal() || active.CancelRequestedAt != nil || active.AgentStatus != nil || active.NativeTurnID != nil || credentials.Expired(time.Now()) {
			return err
		}
		attempt, err := db.New(tx).GetSessionOperation(ctx, db.GetSessionOperationParams{ID: o.ID, SessionID: e.ID})
		if err != nil || attempt.Status != "sending" || len(attempt.Result) != 0 {
			return err
		}
		attempt.Result, _ = json.Marshal(operationResult{Model: &selected})
		retry = true
		return store.SaveOperation(ctx, tx, &attempt)
	})
	if saveErr != nil || !retry {
		// Preserve the definite rejection, including context retirement for
		// injected batches, when the fallback cannot be recorded safely.
		return operationResult{}, errors.Join(err, saveErr)
	}
	agent.Model, agent.Codex.Effort = selected.Model, selected.Effort
	id, err = e.driver.Start(ctx, agent, *record.ThreadID, texts[len(texts)-1:])
	if len(texts) > 1 && errors.Is(err, harness.ErrRejected) {
		return operationResult{}, harness.Failure("context_lost", "Harness rejected the batched assignment after context injection.")
	}
	return operationResult{TurnID: id, Model: &selected}, err
}

// The transaction that observed the terminal turn already recorded sending.
// No user input, injected context, hook or service grant is submitted again.
func (e *Executor) continueModel(ctx context.Context, record store.SessionRecord, next store.ModelContinuation) error {
	agent := record.Configuration.Public.Agent
	agent.Model, agent.Codex.Effort = next.Model.Model, next.Model.Effort
	o := next.Operation
	// Cancellation may have committed between ObserveModel and dispatch.
	// There is no live turn to interrupt if this start was never sent.
	current, err := store.GetRun(ctx, e.Store.Pool, e.ID, *o.RunID)
	if err != nil {
		return errors.Join(errStoreAccess, err)
	}
	if current.CancelRequestedAt != nil && current.AgentStatus == nil && !current.Status.Terminal() {
		return e.Store.Mutate(ctx, e.ID, false, func(tx pgx.Tx, r *store.SessionRecord) error {
			run, err := store.GetRun(ctx, tx, r.ID, *o.RunID)
			if err != nil || run.Status.Terminal() || run.AgentStatus != nil || run.NativeTurnID != nil {
				return err
			}
			o.Status = "failed"
			if err := store.SaveOperation(ctx, tx, &o); err != nil {
				return err
			}
			return store.AgentFinished(ctx, tx, r, &run, session.Cancelled, nil, nil)
		})
	}
	if current.Status != session.Running || current.AgentStatus != nil || current.NativeTurnID != nil {
		return nil
	}
	id, err := e.driver.Start(ctx, agent, *record.ThreadID, []string{next.Text()})
	rejected := errors.Is(err, harness.ErrRejected)
	confirmed := err == nil && id != ""
	err = e.Store.Mutate(ctx, e.ID, false, func(tx pgx.Tx, r *store.SessionRecord) error {
		run, err := store.GetRun(ctx, tx, r.ID, *o.RunID)
		if err != nil || run.Status.Terminal() || run.AgentStatus != nil {
			return err
		}
		switch {
		case confirmed:
			o.Status = "confirmed"
			o.Result, _ = json.Marshal(operationResult{TurnID: id})
			run.NativeTurnID = &id
			run.Observation = new("attached")
		case rejected:
			o.Status = "failed"
		default:
			// Only observe. The original turn's terminal receipt cannot
			// settle this attempt, and another send might execute twice.
			o.Status = "uncertain"
			return store.SaveOperation(ctx, tx, &o)
		}
		if err := store.SaveOperation(ctx, tx, &o); err != nil {
			return err
		}
		if rejected {
			problem := &session.Error{Code: "harness_failed", Message: "Harness rejected the continuation.", Phase: new("execution"), Details: []session.Detail{}}
			return store.AgentFinished(ctx, tx, r, &run, session.Failed, problem, nil)
		}
		return store.PublishRun(ctx, tx, r, &run)
	})
	if err != nil {
		return errors.Join(errStoreAccess, err)
	}
	return nil
}
