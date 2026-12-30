package worker

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

// Called on every tick before hooks/harness. Restoration loads the original grant;
// it never calls issue, and a dead lease never resumes the old model context.
func (e *Executor) serviceCredentials(ctx context.Context, record store.SessionRecord, run store.RunRecord) (bool, error) {
	state, err := e.Store.ServiceCredentials(ctx, e.ID, run.ID)
	if err != nil {
		return false, err
	}
	e.replyMode = ""
	if state.Context.Assignment != nil {
		task, err := agentcontract.Decode(*state.Context.Assignment)
		if err != nil {
			return true, err
		}
		if task.MattermostReply != nil {
			e.replyMode = task.MattermostReply.Mode
			if e.sandbox != nil && (record.SandboxID == nil || *record.SandboxID != e.sandbox.ID()) {
				return true, harness.ErrRejected
			}
		}
	}
	var launch *store.ReplyLaunch
	if e.replyMode != "" && run.CancelRequestedAt == nil && run.ExecutionStartedAt == nil {
		if launch, err = e.Store.CheckReplyStart(ctx, record, run.ID, state); err != nil {
			return true, err
		}
	}
	if len(state.Entries) == 0 {
		return false, nil
	}
	// A recovered worker loads grants before processing the persisted timeout.
	// Never renew or reinstall personal access after a reply's stop time.
	if run.CancelRequestedAt != nil || e.replyMode != "" && replyTimedOut(run, time.Now()) {
		if e.sandbox != nil {
			return false, e.removeCredentialFiles(ctx, state)
		}
		return false, nil
	}
	if state.Expired(time.Now()) {
		return true, e.expireCredentials(ctx, record, run, state, leaseExpired)
	}
	if e.credentialsRetryAt == nil || e.credentialsInvocationID != state.Context.InvocationID {
		e.credentialsRetryAt = map[string]time.Time{}
		e.credentialsInvocationID = state.Context.InvocationID
	}
	changed := false
	for code, entry := range state.Entries {
		if entry.Config.Protocol != "" && !time.Now().Before(e.credentialsRetryAt["audience:"+code]) {
			if err := e.Store.VerifyWorkerRetainedSchedule(ctx, e.ID, run.ID, state); err != nil {
				return true, e.expireCredentials(ctx, record, run, state, credentialCause(code, "audience", err))
			}
			if err := e.Store.CredentialClient.ConfirmLease(ctx, entry.Config, code, state.Context, state.RetainedForService(code), state.ScheduleProof); err != nil {
				return true, e.expireCredentials(ctx, record, run, state, credentialCause(code, "audience", err))
			}
			e.credentialsRetryAt["audience:"+code] = time.Now().Add(15 * time.Second)
		}
	}
	var deferred []session.Detail
	for code, entry := range state.Entries {
		if time.Until(entry.Grant.ExpiresAt) > 60*time.Second || entry.Grant.ExpiresAt.Equal(entry.Grant.RunExpiresAt) || time.Now().Before(e.credentialsRetryAt[code]) {
			continue
		}
		e.credentialsRetryAt[code] = time.Now().Add(10 * time.Second)
		if err := e.Store.VerifyWorkerRetainedSchedule(ctx, e.ID, run.ID, state); err != nil {
			return true, e.expireCredentials(ctx, record, run, state, credentialCause(code, "renew", err))
		}
		grant, err := e.Store.CredentialClient.RenewConfirmed(ctx, entry.Config, code, state.Context, entry.Grant, state.RetainedForService(code), state.ScheduleProof)
		if err != nil {
			// A refusal stops the run now. An unavailable provider is retried while
			// the current lease is valid; the lease itself still bounds access.
			if entry.Config.Protocol != "" && !renewalRetryable(err) {
				return true, e.expireCredentials(ctx, record, run, state, credentialCause(code, "renew", err))
			}
			deferred = append(deferred, credentialCause(code, "renew", err))
			slog.WarnContext(ctx, "Service credential renewal deferred", "session_id", e.ID, "service", code, "code", problemCode(err))
			continue
		} // Retain the original deadline; no permanent-key fallback.
		if err := e.Store.VerifyWorkerRetainedSchedule(ctx, e.ID, run.ID, state); err != nil {
			return true, e.expireCredentials(ctx, record, run, state, credentialCause(code, "renew", err))
		}
		entry.Grant = grant
		state.Entries[code] = entry
		changed = true
	}
	if changed {
		if err := e.Store.SaveServiceCredentials(ctx, e.ID, run.ID, state); err != nil {
			return false, err
		}
	}
	if state.Expired(time.Now()) {
		return true, e.expireCredentials(ctx, record, run, state, append(deferred, leaseExpired)...)
	}
	if e.sandbox == nil {
		return false, nil
	}
	if e.replyMode != "" && replyTimedOut(run, time.Now()) {
		return false, e.removeCredentialFiles(ctx, state)
	}
	if e.credentialsRunID != run.ID {
		e.credentialsPublished = make(map[string]time.Time, len(state.Entries))
		for code, entry := range state.Entries {
			if err := e.installRunCredential(ctx, run, launch, state.Context.InvocationID, entry); err != nil {
				return false, err
			}
			e.credentialsPublished[code] = entry.Grant.RunExpiresAt
		}
		e.credentialsRunID = run.ID
	} else {
		for code, entry := range state.Entries {
			if !entry.Grant.ContinuousRun || e.credentialsPublished[code].Equal(entry.Grant.RunExpiresAt) {
				continue
			}
			// Publish only committed renewals, retrying failed metadata writes
			// on the next tick without touching the model or the token.
			if err := e.publishCredential(ctx, run.ID, state.Context.InvocationID, entry, true); err != nil {
				return false, err
			}
			e.credentialsPublished[code] = entry.Grant.RunExpiresAt
		}
	}
	return false, nil
}

// credentialMetadata describes the run and its confirmed scheduling horizon.
// The short renewable lease remains enforced by the provider and worker.
type credentialMetadata struct {
	ContinuousRun  bool      `json:"continuous_run,omitzero"`
	AccessProtocol string    `json:"access_protocol,omitzero"`
	Schema         int       `json:"schema"`
	RunID          uuid.UUID `json:"run_id"`
	InvocationID   uuid.UUID `json:"invocation_id"`
	RunExpiresAt   time.Time `json:"run_expires_at"`
}

// A slow audience/lease check must not extend the window for installing
// personal access. Recovery uses the deadline saved at the original start.
func (e *Executor) installRunCredential(ctx context.Context, run store.RunRecord, launch *store.ReplyLaunch, invocation uuid.UUID, entry servicecredentials.Entry) error {
	if e.replyMode != "" {
		if e.replyMode != "author_dm" {
			return harness.ErrRejected
		}
		deadline := run.DeadlineAt
		if run.ExecutionStartedAt == nil {
			if launch == nil || launch.Sandbox == "" || launch.Sandbox != e.sandbox.ID() {
				return harness.ErrRejected
			}
			deadline = new(time.Unix(launch.Isolation.Until, 0))
		}
		if deadline == nil {
			return harness.ErrRejected
		}
		until := *deadline
		for _, bound := range []time.Time{entry.Grant.ExpiresAt, entry.Grant.RunExpiresAt} {
			if bound.Before(until) {
				until = bound
			}
		}
		if !time.Now().Before(until) {
			return context.DeadlineExceeded
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, until)
		defer cancel()
	}
	return e.installCredentialFile(ctx, run.ID, invocation, entry)
}

func (e *Executor) installCredentialFile(ctx context.Context, runID, invocationID uuid.UUID, entry servicecredentials.Entry) error {
	return e.publishCredential(ctx, runID, invocationID, entry, false)
}

// A timer callback can lag the actual deadline. Check the clock before
// sending a token or committing staged files, even if Err still returns nil.
func credentialWindow(ctx context.Context) error {
	if until, ok := ctx.Deadline(); ok && !time.Now().Before(until) {
		return context.DeadlineExceeded
	}
	return ctx.Err()
}

func (e *Executor) publishCredential(ctx context.Context, runID, invocationID uuid.UUID, entry servicecredentials.Entry, metadataOnly bool) error {
	if entry.Config.Validate() != nil || runID == uuid.Nil || invocationID == uuid.Nil || entry.Grant.RunExpiresAt.IsZero() {
		return harness.Failure("service_credentials_unavailable", "Invalid stored provider configuration.")
	}
	metadata, err := json.Marshal(credentialMetadata{
		ContinuousRun: entry.Grant.ContinuousRun, AccessProtocol: entry.Config.Protocol,
		Schema: 1, RunID: runID, InvocationID: invocationID, RunExpiresAt: entry.Grant.RunExpiresAt.UTC(),
	})
	if err != nil {
		return err
	}
	relative := strings.TrimPrefix(entry.Config.TokenFile, "~/")
	dir := path.Dir(relative)
	command := `set -eu; umask 077; d="$HOME/` + dir + `"; test ! -L "$d"; mkdir -p "$d"; chmod 700 "$d"; mktemp -d "$d/.run.XXXXXXXX"`
	raw, err := e.sandbox.Run(ctx, command)
	if err != nil {
		return err
	}
	temporary := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(temporary, "/") || strings.ContainsAny(temporary, "\x00\r\n") || !strings.HasPrefix(path.Base(temporary), ".run.") || !strings.HasSuffix(path.Dir(temporary), "/"+dir) {
		return harness.Failure("service_credentials_unavailable", "Token staging path is unavailable.")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = e.sandbox.Run(cleanup, "rm -f -- "+harness.Quote(path.Join(temporary, "run.token"))+" "+harness.Quote(path.Join(temporary, "run.json"))+"; rmdir -- "+harness.Quote(temporary))
	}()
	tokenFile, metadataFile := path.Join(temporary, "run.token"), path.Join(temporary, "run.json")
	if err := credentialWindow(ctx); err != nil {
		return err
	}
	if !metadataOnly {
		if err := e.sandbox.Write(ctx, tokenFile, []byte(entry.Grant.AccessToken)); err != nil {
			return err
		}
	}
	if err := e.sandbox.Write(ctx, metadataFile, metadata); err != nil {
		return err
	}
	if err := credentialWindow(ctx); err != nil {
		return err
	}
	// Publish the new metadata last. A partial replacement must not leave the
	// previous run's deadline next to a new bearer; hooks/model have not started.
	targetToken, targetMetadata := path.Join(path.Dir(temporary), "run.token"), path.Join(path.Dir(temporary), "run.json")
	if metadataOnly {
		_, err = e.sandbox.Run(ctx, "set -eu; chmod 400 "+harness.Quote(metadataFile)+"; mv -f -- "+harness.Quote(metadataFile)+" "+harness.Quote(targetMetadata))
		return err
	}
	_, err = e.sandbox.Run(ctx, "set -eu; chmod 600 "+harness.Quote(tokenFile)+"; chmod 400 "+harness.Quote(metadataFile)+"; rm -f -- "+harness.Quote(targetMetadata)+"; mv -f -- "+harness.Quote(tokenFile)+" "+harness.Quote(targetToken)+"; mv -f -- "+harness.Quote(metadataFile)+" "+harness.Quote(targetMetadata))
	return err
}
func (e *Executor) removeCredentialFiles(ctx context.Context, state servicecredentials.State) error {
	for _, entry := range state.Entries {
		if entry.Config.Validate() != nil {
			return errors.New("invalid stored credential target")
		}
		relative := strings.TrimPrefix(entry.Config.TokenFile, "~/")
		if _, err := e.sandbox.Run(ctx, `set -eu; d="$HOME/`+path.Dir(relative)+`"; test ! -L "$d"; rm -f -- "$d/run.json" "$d/run.token"`); err != nil {
			return err
		}
	}
	e.credentialsRunID = uuid.Nil
	return nil
}

// leaseExpired records that the saved lease or absolute deadline passed.
var leaseExpired = session.Detail{Path: []any{"lease"}, Code: "lease_expired"}

// problemCode returns the protocol code of a provider or connector error, never its message.
func problemCode(err error) string {
	var problem *session.APIError
	if errors.As(err, &problem) && problem.Problem.Code != "" {
		return problem.Problem.Code
	}
	return "unclassified"
}

// credentialCause names the failed check for the worker log.
func credentialCause(service, step string, err error) session.Detail {
	return session.Detail{Path: []any{service, step}, Code: problemCode(err)}
}

// renewalRetryable reports a provider that is temporarily unavailable, not a refusal.
func renewalRetryable(err error) bool {
	return problemCode(err) == "service_credentials_unavailable"
}

func (e *Executor) expireCredentials(ctx context.Context, record store.SessionRecord, run store.RunRecord, state servicecredentials.State, causes ...session.Detail) error {
	// The run error keeps its public contract; the failed check goes to the worker log only.
	for _, cause := range causes {
		slog.WarnContext(ctx, "Service credentials stopped the run", "session_id", e.ID, "run_id", run.ID, "path", cause.Path, "code", cause.Code)
	}
	// Remove local access and stop execution even when the remote revoke is unavailable.
	if record.SandboxID != nil {
		if err := e.ensureSandbox(ctx, &record, &run); err != nil {
			return err
		}
		removeErr := e.removeCredentialFiles(ctx, state)
		// Pause also stops an in-flight hook. Do not resume unconfirmed model memory
		// after an absolute deadline, even if a new grant would now be available.
		pauseErr := e.sandbox.Pause(ctx)
		if err := errors.Join(removeErr, pauseErr); err != nil {
			return err
		}
	}
	return e.Store.Mutate(ctx, e.ID, false, func(tx pgx.Tx, r *store.SessionRecord) error {
		current, err := store.GetRun(ctx, tx, e.ID, run.ID)
		if err != nil {
			return err
		}
		if current.Status.Terminal() {
			return nil
		}
		problem := &session.Error{Code: "service_credentials_expired", Message: "Service credential lease or absolute deadline expired.", Details: []session.Detail{}}
		activeHook := ""
		if current.Phase != nil {
			activeHook = *current.Phase
		}
		if err := store.FailUnfinishedHooks(ctx, tx, run.ID, activeHook, problem); err != nil {
			return err
		}
		if err := store.UpdateSandbox(ctx, tx, r, func(r *store.SessionRecord) {
			r.SandboxState = "unavailable"
			r.SandboxLastKnownState = new("paused")
			r.SandboxError = problem
		}); err != nil {
			return err
		}
		return store.Finish(ctx, tx, r, &current, session.Failed, problem, nil)
	})
}
func (e *Executor) cleanLastCredentials(ctx context.Context) error {
	last, err := e.Store.LastTerminalRun(ctx, e.ID)
	if err != nil {
		return err
	}
	state, err := e.Store.ServiceCredentials(ctx, e.ID, last.ID)
	if err != nil {
		return err
	}
	if len(state.Entries) == 0 {
		return nil
	}
	return errors.Join(e.removeCredentialFiles(ctx, state), e.Store.RevokeTerminalRunCredentials(ctx, e.ID, last.ID))
}
