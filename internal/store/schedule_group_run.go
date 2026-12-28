package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// freshKordGroupRun is an additional condition on the already authenticated
// records of completedSchedule, never an authorization or a cleanup condition.
// It assumes the same snapshot's signature, enrollment, config, first run,
// model and final answer checks. ContinuousRun retains the assignment within
// one run. It is not permission to continue an existing session.
func freshKordGroupRun(record SessionRecord, run RunRecord, state servicecredentials.State, a agentcontract.Assignment) bool {
	p := state.ScheduleProof
	if p == nil || !p.FullText || p.Path != "/api/v1/sessions" || state.OriginScripts != nil ||
		record.ID == uuid.Nil || run.ID == uuid.Nil || record.ID != run.SessionID ||
		p.SessionID != record.ID || p.RunID != run.ID || record.AllowMultipleRuns ||
		run.Number != 1 || record.NextRunNumber != 2 {
		return false
	}

	// The grant map alone omits services that do not use a provider.
	sandbox := record.Configuration.Public.Sandbox.Services
	entry, ok := state.Entries["kord"]
	if !ok || len(state.Entries) != 1 || len(sandbox) != 1 || sandbox[0].Code != "kord" ||
		run.Services == nil || len(run.Services) != 0 {
		return false
	}

	// issueForRequest omits selected_services when projection is unconfigured.
	projected := entry.Config.ProjectServices
	if len(projected) == 0 || slices.Contains(projected, "kord") ||
		!a.ContinuousRun || !state.ContinuousRun() || a.InvocationID != state.Context.InvocationID ||
		a.ScheduledText == nil || a.ScheduledText.WorkspaceID != p.Binding.WorkspaceID ||
		!p.AllowsGenericRetention(entry.Config, a) {
		return false
	}
	kind := a.Audience.ChannelType
	switch a.Delivery.Connector {
	case "telegram":
		return a.Agent == "devkord" && kind == "telegram-managed"
	case "mattermost":
		return (a.Agent == "devkord" || a.Agent == "finance") && (kind == "P" || kind == "G" || kind == "O")
	default:
		return false
	}
}

// CompletedGroupRun belongs only to the independently authenticated read.
// It says nothing about the sandbox image, network, available tools or readers.
type CompletedGroupRun struct {
	NewSession          bool      `json:"new_session"`
	Services            [1]string `json:"services"`
	SessionConfigSHA256 string    `json:"session_config_sha256"`
	SandboxIDSHA256     string    `json:"sandbox_id_sha256"`
}

func (s *Store) completedGroupRun(ctx context.Context, tx pgx.Tx, record SessionRecord, run RunRecord, p *servicecredentials.ScheduleAdmissionProof, a agentcontract.Assignment) (*CompletedGroupRun, error) {
	if record.Namespace == nil || *record.Namespace != "schedule" || record.ExternalKey == nil || *record.ExternalKey != a.Delivery.Thread ||
		record.SandboxError != nil || (record.SandboxState != "ready" && record.SandboxState != "deleting" && record.SandboxState != "deleted") ||
		record.SandboxID == nil || strings.TrimSpace(*record.SandboxID) == "" ||
		record.LaunchID == nil || record.ProcessID == nil || *record.ProcessID <= 0 ||
		record.ThreadID == nil || *record.ThreadID == "" || run.NativeTurnID == nil || *run.NativeTurnID == "" ||
		run.ExecutionStartedAt == nil || run.FinishedAt == nil || run.ExecutionStartedAt.After(*run.FinishedAt) ||
		run.EnvFrom == nil || len(run.EnvFrom) != 0 || run.EnvNames == nil {
		return nil, nil
	}
	ops, err := db.New(tx).ScheduleExecutionJournal(ctx, db.ScheduleExecutionJournalParams{SessionID: record.ID, ID: run.ID})
	if err != nil {
		return nil, err
	}
	mid, ok := freshSandboxStart(ops, record, run)
	if !ok {
		return nil, nil
	}
	input, err := GetMessage(ctx, tx, mid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if input.SessionID != record.ID || input.RunID != run.ID || input.Role != "user" ||
		input.DeliveryStatus == nil || *input.DeliveryStatus != "delivered" || input.Text != a.Text ||
		input.ExternalKey == nil || *input.ExternalKey != p.Key.String() || !s.groupRunEnvironment(record, run, input, p, a) {
		return nil, nil
	}
	sum := sha256.Sum256([]byte(*record.SandboxID))
	return &CompletedGroupRun{NewSession: true, Services: [1]string{"kord"}, SessionConfigSHA256: p.SessionConfigSHA256, SandboxIDSHA256: hex.EncodeToString(sum[:])}, nil
}

// A successful direct Create is adopted atomically with the session ID.
// Reject legacy adoption, discovery after an uncertain Create and replacements.
// Normal deletion retains the ID and may still be in progress at read time.
func freshSandboxStart(ops []Operation, record SessionRecord, run RunRecord) (uuid.UUID, bool) {
	if len(ops) != 4 && len(ops) != 5 {
		return uuid.Nil, false
	}
	create, launch, thread, start := ops[0], ops[1], ops[2], ops[3]
	for i, op := range ops {
		if op.ID == uuid.Nil || op.RunID == nil || *op.RunID != run.ID || op.SessionID != record.ID || op.AbandonedAt != nil ||
			(i < 4 && (op.Status != "confirmed" || op.AttemptedAt == nil || op.CheckAttempts != 0 || len(op.FirstError) != 0 || op.NextCheckAt != nil)) {
			return uuid.Nil, false
		}
	}
	var box struct {
		ID      string `json:"sandbox_id"`
		Adopted bool   `json:"adopted"`
	}
	var process struct {
		PID         int  `json:"pid"`
		Initialized bool `json:"initialized"`
	}
	var conversation struct {
		ID   string  `json:"id"`
		Path *string `json:"path"`
	}
	var params struct {
		ThreadID      string          `json:"thread_id"`
		TurnID        json.RawMessage `json:"turn_id"`
		PreviousTurns []string        `json:"previous_turns"`
		PreviousItems []string        `json:"previous_items"`
	}
	var turn modelStartReceipt
	strict := jsonv2.RejectUnknownMembers(true)
	if create.Kind != "sandbox_create" || create.MessageID != nil || create.DeadlineAt == nil || !create.AttemptedAt.Before(*create.DeadlineAt) ||
		jsonv2.Unmarshal(create.Result, &box, strict) != nil || !box.Adopted || box.ID != *record.SandboxID ||
		launch.Kind != "launch" || launch.ID != *record.LaunchID || launch.MessageID != nil ||
		jsonv2.Unmarshal(launch.Result, &process, strict) != nil || !process.Initialized || process.PID != *record.ProcessID ||
		thread.Kind != "thread" || thread.MessageID != nil || jsonv2.Unmarshal(thread.Result, &conversation, strict) != nil || conversation.ID != *record.ThreadID ||
		start.Kind != "start" || start.MessageID == nil || *start.MessageID == uuid.Nil ||
		jsonv2.Unmarshal(start.Parameters, &params, strict) != nil || params.ThreadID != conversation.ID || string(params.TurnID) != "null" ||
		params.PreviousTurns == nil || len(params.PreviousTurns) != 0 || params.PreviousItems == nil || len(params.PreviousItems) != 0 ||
		jsonv2.Unmarshal(start.Result, &turn, strict) != nil || turn.TurnID != *run.NativeTurnID || turn.UncertainHistory || turn.EmptyOnCancel {
		return uuid.Nil, false
	}
	if len(ops) == 5 {
		var deleted string
		if ops[4].Kind != "sandbox_delete" || jsonv2.Unmarshal(ops[4].Parameters, &deleted) != nil || deleted != box.ID {
			return uuid.Nil, false
		}
	}
	return *start.MessageID, true
}

// The run environment is sealed separately from the session configuration.
// Validate the actual decrypted set and correlate it with the original input.
// The private schedule binding ID is not the operator binding ID.
func (s *Store) groupRunEnvironment(record SessionRecord, run RunRecord, input MessageRecord, p *servicecredentials.ScheduleAdmissionProof, a agentcontract.Assignment) bool {
	const space, files = "ORPHEUS_SPACE_CONTEXT", "ORPHEUS_TELEGRAM_FILES"
	env, err := s.Cipher.DecryptRun(record.ID, run.ID, run.EnvCiphertext)
	if err != nil || !slices.Equal(run.EnvNames, slices.Sorted(maps.Keys(env))) {
		return false
	}
	var c struct {
		Schedule   string    `json:"schedule_id"`
		Occurrence string    `json:"occurrence_id"`
		Owner      string    `json:"owner_email"`
		At         time.Time `json:"scheduled_at"`
		Workspace  string    `json:"workspace"`
		Generation string    `json:"agent"`
		Binding    uuid.UUID `json:"binding_id"`
		Revision   int64     `json:"schedule_revision"`
		Version    string    `json:"version"`
	}
	var meta struct {
		Source     string          `json:"source"`
		Schedule   string          `json:"schedule_id"`
		Occurrence string          `json:"occurrence_id"`
		At         time.Time       `json:"scheduled_at"`
		Files      json.RawMessage `json:"telegram_occurrence_files"`
	}
	if jsonv2.Unmarshal([]byte(env[space]), &c, jsonv2.RejectUnknownMembers(true)) != nil ||
		c.Version != "private-v1" || c.Schedule != a.ScheduledText.ScheduleID || c.Occurrence != a.ScheduledText.OccurrenceID ||
		c.Workspace != p.Binding.WorkspaceID || c.Generation != p.Binding.GenerationID ||
		c.Binding == uuid.Nil || c.Revision < 1 || c.Owner == "" || c.At.IsZero() ||
		jsonv2.Unmarshal(input.Metadata, &meta) != nil || meta.Source != "orpheus_space" ||
		meta.Schedule != c.Schedule || meta.Occurrence != c.Occurrence || !meta.At.Equal(c.At) {
		return false
	}
	if len(env) == 1 {
		return len(meta.Files) == 0
	}
	hooks := record.Configuration.Public.Hooks
	return len(env) == 2 && a.Delivery.Connector == "telegram" && hooks.BeforeRun != nil && hooks.AfterRun != nil &&
		scheduledTelegramJob(env[files], meta.Files, p.Key, a)
}

var telegramJobToken = regexp.MustCompile(`^[A-Za-z0-9_-]{32,512}$`)

// Only the matching empty-input file job is a recognized environment carrier.
// The authenticated Box signer owns endpoint and script enrollment. Do not
// expose the request, or interpret this correlation as a file entitlement.
func scheduledTelegramJob(value string, raw json.RawMessage, key uuid.UUID, a agentcontract.Assignment) bool {
	var request struct {
		Schema    int       `json:"schema"`
		Job       uuid.UUID `json:"job_id"`
		URL       string    `json:"url"`
		Token     string    `json:"token"`
		Protected bool      `json:"protected"`
		Previous  *string   `json:"previous_index"`
	}
	var meta struct {
		Schema    string          `json:"schema"`
		Purpose   string          `json:"purpose"`
		Source    string          `json:"source"`
		Chat      string          `json:"chat_id"`
		Operation string          `json:"operation_key"`
		Job       string          `json:"file_job"`
		Inputs    json.RawMessage `json:"inputs"`
		Receipt   struct {
			Schedule   string `json:"schedule_id"`
			Occurrence string `json:"occurrence_id"`
			Digest     string `json:"assignment_digest"`
			Author     string `json:"author"`
		} `json:"scheduled_file_receipt"`
	}
	if jsonv2.Unmarshal([]byte(value), &request, jsonv2.RejectUnknownMembers(true)) != nil ||
		request.Schema != 1 || request.Job == uuid.Nil || !request.Protected ||
		request.Previous == nil || *request.Previous != "" || !telegramJobToken.MatchString(request.Token) ||
		jsonv2.Unmarshal(raw, &meta) != nil {
		return false
	}
	endpoint, err := url.Parse(request.URL)
	return err == nil && endpoint.Scheme == "https" && endpoint.Hostname() != "" && endpoint.User == nil &&
		!endpoint.ForceQuery && endpoint.RawQuery == "" && endpoint.Fragment == "" && endpoint.EscapedPath() == "/telegram-files/v1/"+request.Job.String() &&
		meta.Schema == "telegram.input.v1" && meta.Purpose == "scheduled_file_job" && meta.Source == a.Delivery.Source &&
		meta.Chat == a.Delivery.Chat && meta.Operation == key.String() && meta.Job == request.Job.String() &&
		(string(meta.Inputs) == "[]" || string(meta.Inputs) == "null") &&
		meta.Receipt.Schedule == a.ScheduledText.ScheduleID && meta.Receipt.Occurrence == a.ScheduledText.OccurrenceID &&
		meta.Receipt.Digest == a.Confirmation.Digest && meta.Receipt.Author == a.Author.Namespace+":"+a.Author.ID
}
