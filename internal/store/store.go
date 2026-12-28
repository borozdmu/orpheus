// Package store owns PostgreSQL transactions, admission, and durable projections.
package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/secret"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

const CapacityLock int64 = 4857668146151
const WorkerLock int64 = 4857668146152

type Store struct {
	Schedule         *servicecredentials.ScheduleVerifier
	CredentialClient servicecredentials.Client
	RunAuthority     *RunAuthorityConfig
	Pool             *pgxpool.Pool
	Settings         config.Settings
	Profiles         config.Profiles
	Cipher           *secret.Cipher
}
type SessionRecord db.Session

func (s SessionRecord) Usage() session.Usage {
	return session.Usage{InputTokens: s.InputTokens, CachedInputTokens: s.CachedInputTokens, OutputTokens: s.OutputTokens, ReasoningOutputTokens: s.ReasoningOutputTokens, TotalTokens: s.TotalTokens}
}

func (s SessionRecord) Sandbox() session.SandboxState {
	return session.SandboxState{State: s.SandboxState, LastKnownState: s.SandboxLastKnownState, Error: s.SandboxError, ID: s.SandboxID, Workspace: s.Workspace}
}

// UpdateSandbox publishes the complete snapshot only when public sandbox data changes.
// The caller's Mutate transaction commits the event and session update together.
func UpdateSandbox(ctx context.Context, tx pgx.Tx, r *SessionRecord, change func(*SessionRecord)) error {
	before := r.Sandbox()
	change(r)
	if reflect.DeepEqual(before, r.Sandbox()) {
		return nil
	}
	return Emit(ctx, tx, r, "sandbox.updated", r.Sandbox())
}

type RunRecord struct {
	session.Run
	EnvCiphertext      *string    `json:"-"`
	CancelAttemptedAt  *time.Time `json:"cancel_attempted_at"`
	NativeTurnID       *string    `json:"native_turn_id"`
	NextDeliveryNumber int        `json:"next_delivery_number"`
	FinalMessageID     *uuid.UUID `json:"final_message_id"`
}
type MessageRecord struct {
	session.Message
	DeliveryNumber *int    `json:"delivery_number"`
	NativeKey      *string `json:"native_key"`
}
type ToolRecord struct {
	session.ToolCall
	NativeKey    *string `json:"native_key"`
	ResultDigest string  `json:"result_digest"`
}
type Operation = db.Operation

func GetSession(ctx context.Context, q db.DBTX, id uuid.UUID, lock bool) (SessionRecord, error) {
	queries := db.New(q)
	var row db.Session
	var err error
	if lock {
		row, err = queries.LockSession(ctx, id)
	} else {
		row, err = queries.GetSession(ctx, id)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		err = session.Problem(404, "session_not_found", "Session not found.")
	}
	return SessionRecord(row), err
}

// RunModel returns the immutable override if this run selected one.
func (s *Store) RunModel(ctx context.Context, runID uuid.UUID) (*session.ModelSelection, error) {
	return runModel(ctx, s.Pool, runID)
}
func runModel(ctx context.Context, q db.DBTX, runID uuid.UUID) (*session.ModelSelection, error) {
	selection, err := db.New(q).GetRunModel(ctx, runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &selection, nil
}

func GetRun(ctx context.Context, q db.DBTX, sid, rid uuid.UUID) (RunRecord, error) {
	v, err := runRecord(db.New(q).GetRun(ctx, db.GetRunParams{SessionID: sid, ID: rid}))
	if errors.Is(err, pgx.ErrNoRows) {
		err = session.Problem(404, "run_not_found", "Run not found.")
	}
	return v, err
}
func ActiveRun(ctx context.Context, q db.DBTX, sid uuid.UUID) (*RunRecord, error) {
	v, err := runRecord(db.New(q).ActiveRun(ctx, sid))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &v, err
}

func GetMessage(ctx context.Context, q db.DBTX, id uuid.UUID) (MessageRecord, error) {
	return messageRecord(db.New(q).GetMessage(ctx, id))
}
func Messages(ctx context.Context, q db.DBTX, rid uuid.UUID) ([]MessageRecord, error) {
	return messageRecords(db.New(q).Messages(ctx, rid))
}
func RunView(ctx context.Context, q db.DBTX, r RunRecord) (session.Run, error) {
	views, err := RunViews(ctx, q, []RunRecord{r})
	if err != nil {
		return session.Run{}, err
	}
	return views[0], nil
}

// RunViews fetches hook results and final messages once for a page of runs.
func RunViews(ctx context.Context, q db.DBTX, records []RunRecord) ([]session.Run, error) {
	views := make([]session.Run, 0, len(records))
	if len(records) == 0 {
		return views, nil
	}
	ids := make([]uuid.UUID, 0, len(records))
	messageIDs := make([]uuid.UUID, 0, len(records))
	for _, r := range records {
		ids = append(ids, r.ID)
		if (r.Status.Terminal() || r.Status == session.Finalizing) && r.FinalMessageID != nil {
			messageIDs = append(messageIDs, *r.FinalMessageID)
		}
	}
	hooks, err := db.New(q).HookExecutionsForRuns(ctx, ids)
	if err != nil {
		return nil, err
	}
	byRun := make(map[uuid.UUID][]session.HookResult, len(records))
	for _, h := range hooks {
		byRun[h.RunID] = append(byRun[h.RunID], session.HookResult{
			ID: h.ID, Name: h.Name, Status: h.Status, StartedAt: h.StartedAt,
			DeadlineAt: h.DeadlineAt, FinishedAt: h.FinishedAt, ExitCode: h.ExitCode,
			Signal: h.Signal, Output: h.Output, OutputCompleteness: h.OutputCompleteness,
			TruncationReason: h.TruncationReason, Error: h.Error,
		})
	}
	byMessage := make(map[uuid.UUID]session.Message, len(messageIDs))
	if len(messageIDs) > 0 {
		messages, err := db.New(q).MessagesByIDs(ctx, messageIDs)
		if err != nil {
			return nil, err
		}
		for _, row := range messages {
			m, _ := messageRecord(row, nil)
			byMessage[m.ID] = m.Message
		}
	}
	for _, r := range records {
		v := r.Run
		if v.EnvNames == nil {
			v.EnvNames = []string{}
		}
		if v.EnvFrom == nil {
			v.EnvFrom = []string{}
		}
		if v.Services == nil {
			v.Services = []session.Service{}
		}
		v.Hooks = byRun[r.ID]
		if v.Hooks == nil {
			v.Hooks = []session.HookResult{}
		}
		v.FinalMessage = nil
		if (r.Status.Terminal() || r.Status == session.Finalizing) && r.FinalMessageID != nil {
			message, ok := byMessage[*r.FinalMessageID]
			if !ok {
				return nil, pgx.ErrNoRows
			}
			v.FinalMessage = &message
		}
		views = append(views, v)
	}
	return views, nil
}
func SessionView(ctx context.Context, q db.DBTX, s SessionRecord) (session.Session, error) {
	views, err := SessionViews(ctx, q, []SessionRecord{s})
	if err != nil {
		return session.Session{}, err
	}
	return views[0], nil
}

// SessionViews loads latest runs and their related data once for the whole page.
// Results retain the input order within the caller's snapshot.
func SessionViews(ctx context.Context, q db.DBTX, records []SessionRecord) ([]session.Session, error) {
	views := make([]session.Session, 0, len(records))
	if len(records) == 0 {
		return views, nil
	}
	ids := make([]uuid.UUID, 0, len(records))
	for _, s := range records {
		ids = append(ids, s.ID)
	}
	runs, err := runRecords(db.New(q).LatestRunsForSessions(ctx, ids))
	if err != nil {
		return nil, err
	}
	runViews, err := RunViews(ctx, q, runs)
	if err != nil {
		return nil, err
	}
	bySession := make(map[uuid.UUID]session.Run, len(runViews))
	for _, r := range runViews {
		bySession[r.SessionID] = r
	}
	attempts, err := fileScriptAttempts(ctx, q, records)
	if err != nil {
		return nil, err
	}
	unavailable, err := sessionRefusals(ctx, q, records)
	if err != nil {
		return nil, err
	}
	refusals, err := modelRefusals(ctx, q, records)
	if err != nil {
		return nil, err
	}
	for _, s := range records {
		r, ok := bySession[s.ID]
		if !ok {
			return nil, pgx.ErrNoRows
		}
		out := session.Session{FileScriptRefresh: true, AllowMultipleRuns: s.AllowMultipleRuns, Usage: s.Usage(), Namespace: s.Namespace, ExternalKey: s.ExternalKey, ID: s.ID, CreatedAt: s.CreatedAt, Configuration: s.Configuration.Public, Sandbox: s.Sandbox(), LastRunID: r.ID, LastRunCreatedAt: r.CreatedAt, Status: r.Status, Phase: r.Phase, FinalMessage: r.FinalMessage, Error: r.Error}
		if s.fileScriptConnector() != "" {
			out.FileScriptBeforeRunSHA256 = config.FileScriptBeforeRunSHA256(s.Configuration.Public)
		}
		if entries, ok := attempts[s.ID]; ok {
			out.FileScriptAttempts = &entries
		}
		out.SessionRefusals = unavailable[s.ID]
		out.ModelRefusals = refusals[s.ID]
		if !r.Status.Terminal() {
			out.ActiveRunID = &r.ID
		}
		views = append(views, out)
	}
	return views, nil
}
func Advisory(ctx context.Context, tx pgx.Tx, key int64) error {
	return db.New(tx).AdvisoryLock(ctx, key)
}
func LockKey(s string) int64 {
	h := sha256.Sum256([]byte(s))
	return int64(binary.BigEndian.Uint64(h[:8]))
}

// Mutate serializes mutations on the session. External I/O must happen outside fn.
// Admission and capacity release acquire the global capacity lock before the row.
func (s *Store) Mutate(ctx context.Context, id uuid.UUID, capacity bool, fn func(pgx.Tx, *SessionRecord) error) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if capacity {
			if err := Advisory(ctx, tx, CapacityLock); err != nil {
				return err
			}
		}
		record, err := GetSession(ctx, tx, id, true)
		if err != nil {
			return err
		}
		// Encode only persisted fields, independently of pointers and nested values
		// that fn may mutate in place.
		before, err := json.Marshal(sessionParams(&record))
		if err != nil {
			return err
		}
		if err := fn(tx, &record); err != nil {
			return err
		}
		after, err := json.Marshal(sessionParams(&record))
		if err != nil {
			return err
		}
		if bytes.Equal(before, after) {
			return nil
		}
		return SaveSession(ctx, tx, &record)
	})
}
func SaveSession(ctx context.Context, tx pgx.Tx, s *SessionRecord) error {
	return db.New(tx).SaveSession(ctx, sessionParams(s))
}
func sessionParams(s *SessionRecord) db.SaveSessionParams {
	return db.SaveSessionParams{
		ID:                         s.ID,
		SandboxState:               s.SandboxState,
		SandboxLastKnownState:      s.SandboxLastKnownState,
		SandboxError:               s.SandboxError,
		SandboxID:                  s.SandboxID,
		ProcessID:                  s.ProcessID,
		LaunchID:                   s.LaunchID,
		ThreadID:                   s.ThreadID,
		HistoryPath:                s.HistoryPath,
		HistoryOffset:              s.HistoryOffset,
		Workspace:                  s.Workspace,
		HarnessHome:                s.HarnessHome,
		SlotReserved:               s.SlotReserved,
		NextRunNumber:              s.NextRunNumber,
		NextEventSequence:          s.NextEventSequence,
		InputTokens:                s.InputTokens,
		CachedInputTokens:          s.CachedInputTokens,
		OutputTokens:               s.OutputTokens,
		ReasoningOutputTokens:      s.ReasoningOutputTokens,
		TotalTokens:                s.TotalTokens,
		CachedInputNativeTotal:     s.CachedInputNativeTotal,
		ReasoningOutputNativeTotal: s.ReasoningOutputNativeTotal,
	}
}
func SaveRun(ctx context.Context, tx pgx.Tx, r *RunRecord) error {
	for _, value := range []**time.Time{&r.ExecutionStartedAt, &r.DeadlineAt, &r.FinishedAt, &r.CancelRequestedAt, &r.CancelAttemptedAt} {
		if *value != nil {
			*value = new((*value).UTC().Truncate(time.Microsecond))
		}
	}
	return db.New(tx).SaveRun(ctx, db.SaveRunParams{
		ID:                    r.ID,
		Status:                r.Status,
		Observation:           r.Observation,
		ExecutionStartedAt:    r.ExecutionStartedAt,
		DeadlineAt:            r.DeadlineAt,
		FinishedAt:            r.FinishedAt,
		CancelRequestedAt:     r.CancelRequestedAt,
		CancelAttemptedAt:     r.CancelAttemptedAt,
		StopReason:            r.StopReason,
		StopMethod:            r.StopMethod,
		Error:                 r.Error,
		NativeTurnID:          r.NativeTurnID,
		NextDeliveryNumber:    r.NextDeliveryNumber,
		FinalMessageID:        r.FinalMessageID,
		Phase:                 r.Phase,
		AgentStatus:           r.AgentStatus,
		AgentError:            r.AgentError,
		InputTokens:           r.Usage.InputTokens,
		CachedInputTokens:     r.Usage.CachedInputTokens,
		OutputTokens:          r.Usage.OutputTokens,
		ReasoningOutputTokens: r.Usage.ReasoningOutputTokens,
		TotalTokens:           r.Usage.TotalTokens,
	})
}

func Emit(ctx context.Context, tx db.DBTX, s *SessionRecord, kind string, data any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	err = db.New(tx).InsertEvent(ctx, db.InsertEventParams{SessionID: s.ID, Sequence: s.NextEventSequence, Type: kind, Data: raw})
	if err == nil {
		s.NextEventSequence++
	}
	return err
}
func PublishRun(ctx context.Context, tx pgx.Tx, s *SessionRecord, r *RunRecord) error {
	if err := SaveRun(ctx, tx, r); err != nil {
		return err
	}
	v, err := RunView(ctx, tx, *r)
	if err != nil {
		return err
	}
	return Emit(ctx, tx, s, "run.updated", v)
}
func PublishMessage(ctx context.Context, tx db.DBTX, s *SessionRecord, m *MessageRecord) error {
	if m.RegisteredSequence == "" || m.RegisteredSequence == "0" {
		m.RegisteredSequence = strconv.FormatInt(s.NextEventSequence, 10)
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	m.CreatedAt = m.CreatedAt.UTC().Truncate(time.Microsecond)
	seq, err := strconv.ParseInt(m.RegisteredSequence, 10, 64)
	if err != nil {
		return err
	}
	err = db.New(tx).UpsertMessage(ctx, db.UpsertMessageParams{
		ExternalKey:        m.ExternalKey,
		Metadata:           m.Metadata,
		ID:                 m.ID,
		SessionID:          m.SessionID,
		RunID:              m.RunID,
		Role:               m.Role,
		Kind:               m.Kind,
		Text:               m.Text,
		DeliveryStatus:     m.DeliveryStatus,
		DeliveryNumber:     m.DeliveryNumber,
		Error:              m.Error,
		NativeKey:          m.NativeKey,
		RegisteredSequence: seq,
		Position:           m.Position,
		CreatedAt:          m.CreatedAt,
	})
	if err != nil {
		return err
	}
	return Emit(ctx, tx, s, "message.updated", m.Message)
}
func PublishTool(ctx context.Context, tx db.DBTX, s *SessionRecord, t *ToolRecord) error {
	if t.RegisteredSequence == "" {
		t.RegisteredSequence = strconv.FormatInt(s.NextEventSequence, 10)
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	t.CreatedAt = t.CreatedAt.UTC().Truncate(time.Microsecond)
	seq, err := strconv.ParseInt(t.RegisteredSequence, 10, 64)
	if err != nil {
		return err
	}
	if t.Input == nil {
		t.Input = json.RawMessage("null")
	}
	t.ResultDigest = resultDigest(t.Result)
	err = db.New(tx).UpsertTool(ctx, db.UpsertToolParams{
		ID:                 t.ID,
		SessionID:          t.SessionID,
		RunID:              t.RunID,
		Name:               t.Name,
		Input:              t.Input,
		Status:             t.Status,
		Result:             t.Result,
		OutputCompleteness: t.OutputCompleteness,
		TruncationReason:   t.TruncationReason,
		NativeKey:          t.NativeKey,
		RegisteredSequence: seq,
		Position:           t.Position,
		CreatedAt:          t.CreatedAt,
		ResultDigest:       t.ResultDigest,
	})
	if err != nil {
		return err
	}
	return Emit(ctx, tx, s, "tool_call.updated", t.ToolCall)
}

// FinishAfterRun resolves a pending cancellation with the completed hook.
func (s *Store) FinishAfterRun(ctx context.Context, tx pgx.Tx, record *SessionRecord, r *RunRecord, status session.Status, problem *session.Error) error {
	if r.Status == session.Finalizing && status == session.Completed && r.userCancelled() {
		cancel, err := s.cancelAfterInventory(ctx, tx, r)
		if err != nil {
			return err
		}
		if cancel {
			status = session.Cancelled
			r.AgentStatus = &status
		}
	}
	return Finish(ctx, tx, record, r, status, problem, r.StopMethod)
}

func Finish(ctx context.Context, tx pgx.Tx, s *SessionRecord, r *RunRecord, status session.Status, problem *session.Error, method *string) error {
	if err := selectFinalMessage(ctx, tx, r); err != nil {
		return err
	}
	r.Status = status
	r.Phase = nil
	r.FinishedAt = new(time.Now().UTC())
	r.Observation = new("attached")
	r.Error = problem
	if status == session.Cancelled {
		r.StopMethod = method
		if method == nil && r.ExecutionStartedAt != nil {
			r.StopMethod = new("graceful")
		}
	}
	messages, err := Messages(ctx, tx, r.ID)
	if err != nil {
		return err
	}
	for i := range messages {
		m := &messages[i]
		if m.DeliveryStatus != nil && *m.DeliveryStatus == "pending" {
			m.DeliveryStatus = new("rejected")
			m.Error = &session.Error{Code: "run_finished_before_delivery", Message: "Run finished before delivery.", Details: []session.Detail{}}
			if err := PublishMessage(ctx, tx, s, m); err != nil {
				return err
			}
		}
	}
	return PublishRun(ctx, tx, s, r)
}

func AgentFinished(ctx context.Context, tx pgx.Tx, s *SessionRecord, r *RunRecord, status session.Status, problem *session.Error, method *string) error {
	r.AgentStatus = &status
	r.AgentError = problem
	if s.Configuration.Public.Hooks.AfterRun == nil || r.ExecutionStartedAt == nil {
		return Finish(ctx, tx, s, r, status, problem, method)
	}
	if err := selectFinalMessage(ctx, tx, r); err != nil {
		return err
	}
	r.Status = session.Finalizing
	r.Phase = new("after_run")
	r.Error = problem
	r.Observation = new("attached")
	if status == session.Cancelled {
		r.StopMethod = method
		if method == nil {
			r.StopMethod = new("graceful")
		}
	}
	return PublishRun(ctx, tx, s, r)
}

func planHooks(ctx context.Context, tx pgx.Tx, s *SessionRecord, r *RunRecord) error {
	hooks := s.Configuration.Public.Hooks
	list := []struct {
		name   string
		script *string
	}{
		{"after_create", hooks.AfterCreate},
		{"before_run", hooks.BeforeRun},
		{"after_run", hooks.AfterRun},
	}
	for _, hook := range list {
		if hook.script == nil {
			continue
		}
		if hook.name == "after_create" {
			already, err := db.New(tx).SuccessfulAfterCreate(ctx, s.ID)
			if err != nil {
				return err
			}
			if already {
				continue
			}
		}
		if err := db.New(tx).InsertHookExecution(ctx, db.InsertHookExecutionParams{
			ID: uuid.New(), SessionID: s.ID, RunID: r.ID, Name: hook.name, Status: "pending",
		}); err != nil {
			return err
		}
	}
	return nil
}

func selectFinalMessage(ctx context.Context, tx pgx.Tx, r *RunRecord) error {
	messages, err := Messages(ctx, tx, r.ID)
	if err != nil {
		return err
	}
	var answer *MessageRecord
	for i := range messages {
		m := &messages[i]
		if m.Role == "assistant" && m.Kind != nil && *m.Kind == "answer" {
			// A later placeholder must not hide an earlier answer from the
			// same run. Keep the usual ordering for file-only results.
			if answer != nil && (strings.TrimSpace(m.Text) == "") != (strings.TrimSpace(answer.Text) == "") {
				if strings.TrimSpace(m.Text) != "" {
					answer = m
				}
				continue
			}
			index := func(m *MessageRecord) int {
				if m.Position == nil {
					return -1
				}
				return m.Position.ItemIndex
			}
			if answer == nil || index(m) >= index(answer) {
				answer = m
			}
		}
	}
	if answer != nil {
		r.FinalMessageID = &answer.ID
	}
	return nil
}

const maxAdmissionMessages = 256

type Admission struct {
	counselInvocation  bool
	reply              *agentcontract.Assignment
	ScheduleProof      *servicecredentials.ScheduleAdmissionProof
	FileScriptDigest   [sha256.Size]byte
	FileScripts        *session.FileScripts
	RetainAssignment   bool
	reportInputDigest  string
	modelInputHash     string
	signedSessionInput bool
	ModelProfile       *string
	policySession      *SessionRecord
	inputMasked        bool
	requestDigest      string
	AccessContext      *session.AccessContext
	InputSubjects      []session.AccessSubject
	InputFingerprint   *string
	Messages           []session.TextMessage
	Create             *session.CreateSession
	Key                uuid.UUID
	SessionID          uuid.UUID
	RunID              uuid.UUID
	Env                map[string]string
	EnvFrom            []string
	Services           []string
}

func fingerprint(a Admission) (string, error) {
	messages := slices.Clone(a.Messages)
	for i := range messages {
		if len(messages[i].Metadata) == 0 {
			continue
		}
		metadata, err := canonicalJSON(messages[i].Metadata)
		if err != nil {
			return "", err
		}
		messages[i].Metadata = metadata
	}
	runEnvNames := slices.Sorted(maps.Keys(a.Env))
	runEnvFrom := slices.Sorted(slices.Values(a.EnvFrom))
	runServices := slices.Sorted(slices.Values(a.Services))
	var value any = struct {
		Messages         []session.TextMessage `json:"messages"`
		InputFingerprint *string               `json:"input_fingerprint,omitzero"`
		EnvNames         []string              `json:"env_names,omitzero"`
		EnvFrom          []string              `json:"env_from,omitzero"`
		Services         []string              `json:"services,omitzero"`
		ModelProfile     *string               `json:"model_profile,omitzero"`
		FileScripts      *session.FileScripts  `json:"file_scripts,omitzero"`
	}{messages, a.InputFingerprint, runEnvNames, runEnvFrom, runServices, a.ModelProfile, a.FileScripts}
	if a.Create != nil {
		c := a.Create.Configuration
		if c.Sandbox.EnvFrom == nil {
			c.Sandbox.EnvFrom = []string{}
		}
		names := slices.Sorted(maps.Keys(c.Sandbox.Env))
		if names == nil {
			names = []string{}
		}
		value = struct {
			SessionRefusal    *session.SessionRefusalRef `json:"session_refusal,omitzero"`
			AllowMultipleRuns bool                       `json:"allow_multiple_runs,omitzero"`
			Namespace         *string                    `json:"namespace,omitzero"`
			ExternalKey       *string                    `json:"external_key,omitzero"`
			InputFingerprint  *string                    `json:"input_fingerprint,omitzero"`
			Configuration     any                        `json:"configuration"`
			Messages          []session.TextMessage      `json:"messages"`
			RunEnvNames       []string                   `json:"run_env_names,omitzero"`
			RunEnvFrom        []string                   `json:"run_env_from,omitzero"`
			RunServices       []string                   `json:"run_services,omitzero"`
		}{SessionRefusal: a.Create.SessionRefusal, AllowMultipleRuns: a.Create.AllowMultipleRuns, Namespace: a.Create.Namespace, ExternalKey: a.Create.ExternalKey, InputFingerprint: a.Create.InputFingerprint, Configuration: struct {
			Agent   session.AgentInput  `json:"agent"`
			Sandbox any                 `json:"sandbox"`
			Limits  session.Limits      `json:"limits"`
			Hooks   *session.HooksInput `json:"hooks,omitzero"`
		}{Agent: c.Agent, Sandbox: struct {
			Template string   `json:"template"`
			Env      []string `json:"env"`
			EnvFrom  []string `json:"env_from"`
			Services []string `json:"services,omitzero"`
		}{c.Sandbox.Template, names, c.Sandbox.EnvFrom, slices.Sorted(slices.Values(c.Sandbox.Services))}, Limits: c.Limits, Hooks: c.Hooks}, Messages: messages, RunEnvNames: runEnvNames, RunEnvFrom: runEnvFrom, RunServices: runServices}
	}
	if a.AccessContext != nil || len(a.InputSubjects) > 0 {
		access := a.AccessContext
		if access != nil {
			// Opaque nested objects must not make equivalent retries conflict.
			// Keep decimal values lossless and do not mutate the caller's snapshot.
			canonical := *access
			canonical.ScopeContext = make(session.AccessScopeContext, len(access.ScopeContext))
			for field, raw := range access.ScopeContext {
				v, err := canonicalJSON(raw)
				if err != nil {
					return "", err
				}
				canonical.ScopeContext[field] = v
			}
			access = &canonical
		}
		value = struct {
			Value            any                                        `json:"value"`
			AccessContext    *session.AccessContext                     `json:"access_context,omitzero"`
			InputSubjects    []session.AccessSubject                    `json:"input_subjects,omitzero"`
			RetainAssignment bool                                       `json:"retain_assignment,omitzero"`
			ScheduleProof    *servicecredentials.ScheduleAdmissionProof `json:"schedule_proof,omitzero"`
		}{value, access, a.InputSubjects, a.RetainAssignment, a.ScheduleProof}
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}

func (a Admission) validate() error {
	if a.Create != nil && a.Create.SessionRefusal != nil {
		ref := a.Create.SessionRefusal
		if ref.SessionID == uuid.Nil || ref.RequestKey == uuid.Nil || !a.sessionRefusalCandidate() {
			return sessionRefusalConflict()
		}
	}
	if a.FileScripts != nil && (a.Create != nil || a.SessionID == uuid.Nil || a.RunID != uuid.Nil) {
		return session.Problem(422, "validation_error", "File scripts can only be updated with a new run.")
	}
	if len(a.Messages) == 0 {
		problem := session.Problem(422, "validation_error", "At least one message is required.")
		problem.Problem.Details = []session.Detail{{Path: []any{"body", "messages"}, Code: "required"}}
		return problem
	}
	if len(a.Messages) > maxAdmissionMessages {
		problem := session.Problem(422, "validation_error", "Too many messages.")
		problem.Problem.Details = []session.Detail{{Path: []any{"body", "messages"}, Code: "invalid_value"}}
		return problem
	}
	if err := a.validateExternal(); err != nil {
		return err
	}
	if a.AccessContext != nil {
		if err := a.AccessContext.Validate(); err != nil {
			return err
		}
	}
	for i, message := range a.Messages {
		if err := config.ValidateText(message.Text, i); err != nil {
			return err
		}
		if len(message.Metadata) > 0 {
			var object map[string]json.RawMessage
			if err := json.Unmarshal(message.Metadata, &object); err != nil || object == nil {
				problem := session.Problem(422, "validation_error", "Message metadata must be a JSON object.")
				problem.Problem.Details = []session.Detail{{Path: []any{"body", "messages", i, "metadata"}, Code: "invalid_type"}}
				return problem
			}
		}
	}
	return nil
}

// accept locks idempotency first, then capacity (except steer), then the session
// row. Mutate follows the same capacity-before-session order.
func (s *Store) accept(ctx context.Context, a Admission) (result session.Acceptance, err error) {
	if a.Create != nil {
		a.Messages = a.Create.Messages
		a.InputFingerprint = a.Create.InputFingerprint
		a.Env = a.Create.Env
		a.EnvFrom = a.Create.EnvFrom
		a.Services = a.Create.Services
		a.AccessContext = a.Create.AccessContext
	}
	if err := a.validate(); err != nil {
		return result, err
	}
	op, resource := "create", "sessions"
	if a.SessionID != uuid.Nil {
		op, resource = "run", a.SessionID.String()
	}
	if a.RunID != uuid.Nil {
		op, resource = "steer", a.RunID.String()
	}
	digest, err := fingerprint(a)
	if err != nil {
		return result, err
	}
	if a.requestDigest != "" {
		digest = a.requestDigest
	}
	if prior, found, err := s.replay(ctx, s.Pool, a, op, resource, digest); err != nil || found {
		return prior, err
	}
	if a.counselInvocation {
		if err := unusedInvocation(ctx, s.Pool, a.AccessContext.InvocationID); err != nil {
			return result, err
		}
	}
	input, err := a.scriptInput(ctx, s.Pool)
	if err != nil {
		return result, err
	}
	var refusalErr error
	if input != nil && input.id != uuid.Nil {
		defer func() {
			if refusalErr != nil {
				// The file claim and refusal share the same commit outcome.
				return
			}
			// A transport or commit error is not proof of rejection.
			if problem, ok := errors.AsType[*session.APIError](err); ok && problem.Status >= 400 && problem.Status < 500 {
				var outcome json.RawMessage
				if problem.Status == 409 && problem.Problem.Code == "service_scope_changed" {
					outcome = json.RawMessage(`{"reason":"service_scope_changed"}`)
				}
				if e := input.transition(ctx, s.Pool, a.SessionID, "sending", "failed", outcome); e != nil {
					err = e
				}
			}
		}()
	}
	var hooks session.HooksConfiguration
	var credentials servicecredentials.State
	if a.FileScripts != nil {
		hooks, err = s.prepareFileScripts(a.policySession, *a.FileScripts)
	}
	if err == nil {
		credentials, err = s.issueCredentials(ctx, a)
	}
	if err != nil {
		if prior, found, replayErr := s.replay(ctx, s.Pool, a, op, resource, digest); replayErr != nil || found {
			return prior, replayErr
		}
		return result, err
	}
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := Advisory(ctx, tx, LockKey(op+":"+resource+":"+a.Key.String())); err != nil {
			return err
		}
		prior, found, err := s.replay(ctx, tx, a, op, resource, digest)
		if err != nil {
			return err
		}
		if found {
			result = prior
			return nil
		}
		var runServices []session.Service
		var runEnvFrom []string
		if a.RunID == uuid.Nil {
			runEnvFrom, runServices, err = config.ResolveServices(a.Env, a.EnvFrom, a.Services, s.Profiles)
			if err != nil {
				return err
			}
			if err := config.ValidateRunEnvironment(a.Env, runEnvFrom, s.Profiles.EnvironmentAllowlist(s.Settings.HarnessEnvAllowlist)); err != nil {
				return err
			}
		}
		if a.RunID == uuid.Nil {
			if err := Advisory(ctx, tx, CapacityLock); err != nil {
				return err
			}
		}
		var record SessionRecord
		if a.Create != nil {
			resolved, err := config.Resolve(a.Create.Configuration, s.Profiles, s.Settings.HarnessEnvAllowlist, s.Settings.DefaultMaxSessionTokens)
			if err != nil {
				return err
			}
			resolved.SandboxOwner, err = s.sandboxOwner(resolved.Public.Agent.Profile, credentials)
			if err != nil {
				return err
			}
			resolved.InputMasked = a.inputMasked
			id := uuid.New()
			token, err := s.Cipher.Encrypt(id, a.Create.Configuration.Sandbox.Env)
			if err != nil {
				return err
			}
			record, err = sessionRecord(db.New(tx).CreateSession(ctx, db.CreateSessionParams{AllowMultipleRuns: a.Create.AllowMultipleRuns, Namespace: a.Create.Namespace, ExternalKey: a.Create.ExternalKey, ID: id, Configuration: resolved, EnvCiphertext: token}))
			if err != nil {
				return err
			}
		} else {
			record, err = GetSession(ctx, tx, a.SessionID, true)
			if err != nil {
				return err
			}
		}
		if a.Create == nil {
			credentials.OriginScripts, err = s.scheduleAdmissionOrigin(ctx, tx, record, a)
			if err != nil {
				return err
			}
		}
		if a.Create != nil && a.Create.SessionRefusal != nil {
			// Lock the source before the conversation, as for a file claim.
			_, err := db.New(tx).LockSession(ctx, a.Create.SessionRefusal.SessionID)
			if errors.Is(err, pgx.ErrNoRows) {
				return sessionRefusalConflict()
			}
			if err != nil {
				return err
			}
		}
		if input != nil {
			if err := input.verify(ctx, tx, record.ID, a); err != nil {
				return err
			}
			if err := input.checkSessionRefusals(ctx, tx, record, a, credentials); err != nil {
				return err
			}
		}
		if a.Create == nil && a.RunID == uuid.Nil {
			owner, err := s.sandboxOwner(record.Configuration.Public.Agent.Profile, credentials)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(owner, record.Configuration.SandboxOwner) {
				return session.Problem(403, "sandbox_owner_changed", "A separate session is required for this owner.")
			}
		}
		if a.Create == nil && a.RunID == uuid.Nil && !record.AllowMultipleRuns {
			return session.Problem(409, "multiple_runs_not_allowed", "This session allows only one run. Create a new session for another run, or set allow_multiple_runs=true when creating a session that must support continuation.")
		}
		if a.RunID == uuid.Nil && (record.SandboxState == "unavailable" || record.SandboxState == "deleting" || record.SandboxState == "deleted") {
			problem := session.Problem(409, "session_unavailable", "Session environment is unavailable. Create a new session with the required context.")
			ordinary := a.sessionRefusalCandidate() && credentials.ContinuousRun() && input != nil && input.id == uuid.Nil
			if !ordinary && (!a.skillRefusalCandidate() || input == nil || input.id == uuid.Nil) {
				return problem
			}
			if err := s.checkCredentials(ctx, tx, record, a, credentials); err != nil {
				return err
			}
			if err := input.checkModelRefusals(ctx, tx, a); err != nil {
				return err
			}
			if ordinary {
				if err := s.recordSessionRefusal(ctx, tx, record, a, credentials, input); err != nil {
					return err
				}
			} else if err := s.recordModelRefusal(ctx, tx, record, a, credentials, input, "session_unavailable"); err != nil {
				return err
			}
			refusalErr = problem
			return nil
		}
		var run RunRecord
		// A new assignment needs its own confirmed renewal mode even in an
		// existing thread. A previous run's admission never carries over.
		if BudgetExhausted(record) && !credentials.ContinuousRun() {
			return session.Problem(409, "token_limit_exceeded", "Session token budget is exhausted.")
		}
		if a.RunID != uuid.Nil {
			run, err = GetRun(ctx, tx, record.ID, a.RunID)
			if err != nil {
				return err
			}
			if run.Status != session.Running || run.CancelRequestedAt != nil {
				return session.Problem(409, "run_not_accepting_messages", "Run is not accepting messages.")
			}
			if err := s.checkCredentials(ctx, tx, record, a, credentials); err != nil {
				return err
			}
			if err := input.checkModelRefusals(ctx, tx, a); err != nil {
				return err
			}
		} else {
			active, err := ActiveRun(ctx, tx, record.ID)
			if err != nil {
				return err
			}
			if active != nil {
				return session.Problem(409, "session_busy", "Session already has an unfinished run.")
			}
			if err := s.checkCredentials(ctx, tx, record, a, credentials); err != nil {
				return err
			}
			// Keep the original admission order. Only a signed Mattermost
			// continuation can commit a refusal instead of the provisional run.
			runTx := tx
			canRecordRefusal := a.modelRefusalCandidate()
			if canRecordRefusal {
				runTx, err = tx.Begin(ctx)
				if err != nil {
					return err
				}
			}
			if a.FileScripts != nil {
				previous := record.Configuration.Public.Hooks
				if err := refreshFileScripts(ctx, runTx, &record, a.policySession.Configuration.Public.Hooks, hooks); err != nil {
					return err
				}
				// Save only after the pinned transition and the locked pair check.
				// A verified return to the first pair needs no historical copy.
				if credentials.ScheduleProof != nil && credentials.OriginScripts == nil {
					credentials.OriginScripts = &servicecredentials.ScheduleOriginScripts{BeforeRun: *previous.BeforeRun, AfterRun: *previous.AfterRun}
				}
				if pair := credentials.OriginScripts; pair != nil && *hooks.BeforeRun == pair.BeforeRun && *hooks.AfterRun == pair.AfterRun {
					credentials.OriginScripts = nil
				}
			}
			if _, err := s.Profiles.SessionSkills(record.Namespace, record.Configuration.Public); err != nil {
				return err
			}
			if !record.SlotReserved {
				count, err := db.New(runTx).CountReserved(ctx)
				if err != nil {
					return err
				}
				if count >= int64(s.Settings.MaxConcurrentSessions) {
					return session.Problem(503, "capacity_exhausted", "Concurrent session limit reached.")
				}
				record.SlotReserved = true
			}
			runID := uuid.New()
			token, e := s.Cipher.EncryptRun(record.ID, runID, a.Env)
			if e != nil {
				return e
			}
			envNames := slices.Sorted(maps.Keys(a.Env))
			if envNames == nil {
				envNames = []string{}
			}
			run, err = runRecord(db.New(runTx).CreateRun(ctx, db.CreateRunParams{InputFingerprint: a.InputFingerprint, ID: runID, SessionID: record.ID, Number: record.NextRunNumber, EnvCiphertext: token, EnvNames: envNames, EnvFrom: runEnvFrom, Services: runServices}))
			if err != nil {
				return err
			}
			if err := input.checkModelRefusals(ctx, runTx, a); err != nil {
				return err
			}
			if a.ModelProfile != nil {
				selection, err := config.ResolveRunModel(s.Profiles, record.Configuration, *a.ModelProfile)
				if err != nil {
					if !canRecordRefusal || !incompatibleModel(err) {
						return err
					}
					if rollbackErr := runTx.Rollback(ctx); rollbackErr != nil {
						return rollbackErr
					}
					if saveErr := s.recordModelRefusal(ctx, tx, record, a, credentials, input, ""); saveErr != nil {
						return saveErr
					}
					refusalErr = err
					return nil
				}
				if canRecordRefusal {
					if err := runTx.Commit(ctx); err != nil {
						return err
					}
				}
				owner, err := s.sandboxOwner(*a.ModelProfile, credentials)
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(owner, record.Configuration.SandboxOwner) {
					return session.Problem(403, "sandbox_owner_changed", "A separate session is required for this owner.")
				}
				if err := db.New(tx).InsertRunModel(ctx, db.InsertRunModelParams{RunID: runID, Selection: *selection}); err != nil {
					return err
				}
			}
			if err := s.insertCredentials(ctx, tx, record, run.ID, credentials); err != nil {
				return err
			}
			record.NextRunNumber++
		}
		for index, input := range a.Messages {
			m := MessageRecord{
				ExternalKey: input.ExternalKey, Metadata: input.Metadata, ID: uuid.New(),
				SessionID:      record.ID,
				RunID:          run.ID,
				Role:           "user",
				Text:           input.Text,
				DeliveryStatus: new("pending"),
				DeliveryNumber: new(run.NextDeliveryNumber),
			}
			run.NextDeliveryNumber++
			if err := PublishMessage(ctx, tx, &record, &m); err != nil {
				return err
			}
			if len(a.InputSubjects) > 0 {
				subject, err := json.Marshal(a.InputSubjects[index])
				if err != nil {
					return err
				}
				if err := db.New(tx).InsertInputSubject(ctx, db.InsertInputSubjectParams{MessageID: m.ID, Subject: subject}); err != nil {
					return err
				}
			}
			result.MessageID = m.ID
		}
		if a.RunID == uuid.Nil {
			if err := planHooks(ctx, tx, &record, &run); err != nil {
				return err
			}
			err = PublishRun(ctx, tx, &record, &run)
		} else {
			err = SaveRun(ctx, tx, &run)
		}
		if err != nil {
			return err
		}
		if err := SaveSession(ctx, tx, &record); err != nil {
			return err
		}
		result.SessionID, result.RunID = record.ID, run.ID
		if input != nil && input.id != uuid.Nil {
			outcome, err := json.Marshal(result)
			if err != nil {
				return err
			}
			if err := input.transition(ctx, tx, record.ID, "sending", "confirmed", outcome); err != nil {
				return err
			}
		}
		err = db.New(tx).InsertIdempotency(ctx, db.InsertIdempotencyParams{
			Operation:   op,
			Resource:    resource,
			Key:         a.Key,
			Fingerprint: digest,
			SessionID:   result.SessionID,
			RunID:       result.RunID,
			MessageID:   result.MessageID,
		})
		return err
	})
	if err == nil {
		err = refusalErr
	}
	return result, err
}
func (s *Store) Cancel(ctx context.Context, sid, rid uuid.UUID) (session.Cancellation, error) {
	var out session.Cancellation
	err := s.Mutate(ctx, sid, true, func(tx pgx.Tx, record *SessionRecord) error {
		run, err := GetRun(ctx, tx, sid, rid)
		if err != nil {
			return err
		}
		if run.Status == session.Finalizing && run.CancelRequestedAt == nil {
			return session.Problem(409, "run_not_cancellable", "The agent has finished; the final hook cannot be cancelled.")
		}
		if !run.Status.Terminal() && run.CancelRequestedAt == nil {
			run.CancelRequestedAt = new(time.Now().UTC())
			run.StopReason = new("user_request")
			if run.Status == session.Accepted {
				if err := db.New(tx).SkipPendingHooks(ctx, run.ID); err != nil {
					return err
				}
				if err := Finish(ctx, tx, record, &run, session.Cancelled, nil, nil); err != nil {
					return err
				}
				if record.SandboxState == "not_created" || (record.AllowMultipleRuns && record.SandboxState == "paused") {
					record.SlotReserved = false
				}
			} else {
				run.Status = session.Cancelling
				if err := PublishRun(ctx, tx, record, &run); err != nil {
					return err
				}
			}
		} else if !run.Status.Terminal() && run.CancelRequestedAt != nil && machineRunLimit(run.StopReason) {
			// The worker may have requested a stop first. An explicit cancellation
			// fences a report successor without restarting the stop or final hook.
			report, err := db.New(tx).IsAcceptedReportRun(ctx, run.ID)
			if err != nil {
				return err
			}
			if report {
				run.StopReason = new("user_request")
				if err := PublishRun(ctx, tx, record, &run); err != nil {
					return err
				}
			}
		}
		out = session.Cancellation{RunID: rid, Status: run.Status}
		return nil
	})
	return out, err
}
func (s *Store) Snapshot(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, s.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, fn)
}
func (s *Store) Read(ctx context.Context, sid uuid.UUID) (SessionRecord, *RunRecord, error) {
	var record SessionRecord
	var run *RunRecord
	err := s.Snapshot(ctx, func(tx pgx.Tx) error {
		var err error
		record, err = GetSession(ctx, tx, sid, false)
		if err != nil {
			return err
		}
		run, err = ActiveRun(ctx, tx, sid)
		return err
	})
	return record, run, err
}
func (s *Store) Reserved(ctx context.Context) ([]uuid.UUID, error) {
	return db.New(s.Pool).ReservedSessions(ctx)
}

// TryWorkerLock must use the worker's dedicated physical connection.
func TryWorkerLock(ctx context.Context, conn *pgx.Conn) (bool, error) {
	return db.New(conn).TryWorkerLock(ctx, WorkerLock)
}
