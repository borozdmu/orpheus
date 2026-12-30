package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"
	"math"
	"os"
	"reflect"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// A detached signature never supplies inputs, model parameters or the reply.
// Reconstruct the entire signed document from the local run. Approval and
// isolation have different purposes and independently pinned verification keys.
type replySeal struct {
	Issued    int64  `json:"issued"`
	Until     int64  `json:"until"`
	Signature []byte `json:"signature"`
}
type replyEvidence struct {
	Purpose                  string
	Invocation, Session, Run uuid.UUID
	Digest                   string
	Author                   agentcontract.Principal
	Destination              agentcontract.Route
	Profile                  session.ResolvedConfiguration
	Sandbox                  string
	Final                    uuid.UUID
	Text                     string
	Issued, Until            int64
}

func (s *Store) replyProfile(a agentcontract.Assignment, actual session.ResolvedConfiguration) bool {
	p := s.Profiles.MattermostReply
	if !p.Valid() || a.Delivery.Source != p.Source || actual.Harness != "codex" || actual.SandboxOwner != nil ||
		actual.Credentials.Key != "" || actual.Credentials.Store != nil || actual.Credentials.AccountID != "" ||
		actual.Credentials.Mode != "api_key" || actual.Credentials.BaseURL == "" || actual.Credentials.APIKeyEnv == "" ||
		actual.Public.Agent.Profile != p.Profile || actual.Public.Sandbox.Template != p.Template ||
		actual.Public.Agent.Instructions != "" || actual.InputMasked || s.Profiles.Profiles[p.Profile].MaskInput ||
		len(actual.Public.Sandbox.EnvFrom)+len(actual.Public.Sandbox.EnvNames) != 0 {
		return false
	}
	// Resolve against the operator snapshot. No inherited services, hooks, role
	// overrides, model fallback, account home or reusable group credentials.
	in := session.ConfigurationInput{Agent: session.AgentInput{Profile: p.Profile}, Sandbox: session.SandboxInput{Template: p.Template}, Limits: actual.Public.Limits}
	if a.MattermostReply.Mode == "author_dm" {
		if s.Profiles.Services["kord"].BeforeRun != nil {
			return false
		}
		in.Sandbox.Services = []string{"kord"}
	}
	clean, err := config.Resolve(in, s.Profiles, nil, 0)
	return err == nil && reflect.DeepEqual(clean, actual)
}

func expectedReply(a agentcontract.Assignment, r SessionRecord, rid uuid.UUID, box string) replyEvidence {
	purpose := "orpheus.mm.v1/isolated/fresh-question-only/no-history-files-tools-actions-or-sources/model-only"
	if a.MattermostReply.Mode == "author_dm" {
		purpose = "orpheus.mm.v1/isolated/fresh-author-only/no-history-or-shared-sources/model-and-personal-kord-only"
	}
	return replyEvidence{Purpose: purpose, Invocation: a.InvocationID, Session: r.ID, Run: rid, Digest: a.Confirmation.Digest, Author: a.Author, Destination: a.Delivery, Profile: r.Configuration, Sandbox: box}
}

func (e replyEvidence) verify(encoded string, seal replySeal, at time.Time) bool {
	key, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(key) != ed25519.PublicKeySize || seal.Issued <= 0 || seal.Issued > at.Unix() || seal.Until <= at.Unix() ||
		seal.Until-seal.Issued > 1200 || e.Session == uuid.Nil || e.Run == uuid.Nil || e.Sandbox == "" {
		return false
	}
	e.Issued, e.Until = seal.Issued, seal.Until
	raw, err := json.Marshal(e)
	return err == nil && ed25519.Verify(key, raw, seal.Signature)
}

// Host-only, bounded signed evidence. Never take a path from the request.
func readReplySeal(p *config.ReplyPolicy, id uuid.UUID, kind string) (replySeal, error) {
	var seal replySeal
	root, err := os.OpenRoot(p.Evidence)
	if err != nil {
		return seal, replyDenied()
	}
	defer func() { _ = root.Close() }()
	name := id.String() + "." + kind + ".json"
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1024 {
		return seal, replyDenied()
	}
	f, err := root.Open(name)
	if err != nil {
		return seal, replyDenied()
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || len(raw) > 1024 || jsonv2.Unmarshal(raw, &seal, jsonv2.RejectUnknownMembers(true)) != nil {
		return seal, replyDenied()
	}
	return seal, nil
}

// Stored inside the existing start operation, which survives sandbox cleanup.
type ReplyLaunch struct {
	Sandbox   string    `json:"sandbox"`
	Isolation replySeal `json:"isolation"`
}

func (s *Store) replyIsolation(r SessionRecord, rid uuid.UUID, a agentcontract.Assignment) (*ReplyLaunch, error) {
	p := s.Profiles.MattermostReply
	if !s.replyProfile(a, r.Configuration) || r.SandboxID == nil {
		return nil, replyDenied()
	}
	seal, err := readReplySeal(p, rid, "isolation")
	if err != nil || !expectedReply(a, r, rid, *r.SandboxID).verify(p.IsolationKey, seal, time.Now()) {
		return nil, replyDenied()
	}
	return &ReplyLaunch{Sandbox: *r.SandboxID, Isolation: seal}, nil
}

func (s *Store) confirmReply(ctx context.Context, access session.AccessContext) error {
	cfg := s.Profiles.Services["kord"].ProviderFor(&access)
	if cfg == nil || s.CredentialClient.Confirm(ctx, *cfg, "kord", access) != nil {
		return replyDenied()
	}
	return nil
}

// Called outside the transaction, before recording a dispatch. Never turn
// existing history, a steer or an unconfirmed start into a clean first input.
func (s *Store) PrepareReplyTurn(ctx context.Context, r SessionRecord, run RunRecord, state servicecredentials.State, agent session.AgentConfiguration, messages []MessageRecord, clean bool) (*ReplyLaunch, error) {
	if state.Context.Assignment == nil {
		return nil, nil
	}
	task, err := agentcontract.Decode(*state.Context.Assignment)
	if err != nil {
		return nil, err
	}
	if task.MattermostReply == nil {
		return nil, nil
	}
	if !clean || run.Number != 1 || run.NativeTurnID != nil || run.ExecutionStartedAt != nil || run.CancelRequestedAt != nil ||
		run.SessionID != r.ID || r.ProcessID == nil || *r.ProcessID <= 0 || r.LaunchID == nil || *r.LaunchID == uuid.Nil ||
		r.ThreadID == nil || *r.ThreadID == "" || len(messages) != 1 || messages[0].Role != "user" || messages[0].Text != task.Text ||
		messages[0].SessionID != r.ID || messages[0].RunID != run.ID || agent != r.Configuration.Public.Agent ||
		s.checkReply(&task, state, r) != nil || s.confirmReply(ctx, state.Context) != nil {
		return nil, replyDenied()
	}
	return s.replyIsolation(r, run.ID, task)
}

// Authenticate the exact claim before remote I/O. The locked transition
// compares the returned witness to the row it rereads, including the route.
func (s *Store) confirmReplyClaim(ctx context.Context, q db.DBTX, sid, rid uuid.UUID, u *DeliveryUpdate) error {
	if u.TextSHA256 == nil {
		return nil
	}
	if u.Action != "claim" || !deliveryKey.MatchString(*u.TextSHA256) {
		return replyDenied()
	}
	row, err := db.New(q).GetServiceCredentials(ctx, rid)
	var access session.AccessContext
	if err != nil || row.RunID != rid || json.Unmarshal(row.AccessContext, &access) != nil || access.Validate() != nil ||
		access.Assignment == nil || access.InvocationID != row.InvocationID {
		return replyDenied()
	}
	a, err := agentcontract.Decode(*access.Assignment)
	cfg := s.Profiles.Services["kord"].ProviderFor(&access)
	if err != nil || a.MattermostReply == nil || cfg == nil || !s.replyProfileSource(a) ||
		!s.CredentialClient.VerifyAssignmentEnvelope(*cfg, a, agentcontract.DeliveryPath(sid, rid), u.AttemptID, u.Digest, u.Signature) {
		return replyDenied()
	}
	record, err := GetSession(ctx, q, sid, false)
	if err != nil || record.ID != sid || record.Namespace == nil || record.ExternalKey == nil || *record.ExternalKey != sourceKey(a) ||
		a.InvocationID != row.InvocationID || !s.deliveryBinding(*cfg, access, a) {
		return replyDenied()
	}
	run, err := GetRun(ctx, q, sid, rid)
	if err != nil || run.SessionID != sid || run.ID != rid || s.checkReplyDelivery(ctx, q, &record, run, a, *u) != nil {
		return replyDenied()
	}
	witness, err := s.CredentialClient.ConfirmReplyDelivery(ctx, *cfg, a, replyBinding(run, *u))
	if err != nil {
		return replyDenied()
	}
	u.witness = &witness
	return nil
}

func (s *Store) replyProfileSource(a agentcontract.Assignment) bool {
	p := s.Profiles.MattermostReply
	return p.Valid() && p.Source == a.Delivery.Source
}
func replyBinding(run RunRecord, u DeliveryUpdate) agentcontract.ReplyDelivery {
	return agentcontract.ReplyDelivery{SessionID: run.SessionID, RunID: run.ID, FinalMessageID: *run.FinalMessageID, AttemptID: u.AttemptID, TextSHA256: *u.TextSHA256}
}

// The signed request binds the outgoing bytes. A separate independent
// review covers the full final message, its audience and its original run.
// No connector call takes place under the session lock.
func (s *Store) MattermostReplyPolicy(ctx context.Context, q db.DBTX, r SessionRecord, run RunRecord, a agentcontract.Assignment, m MessageRecord, u DeliveryUpdate) error {
	e, err := s.reviewStatement(ctx, q, r, run, a, m, u)
	if err != nil {
		return err
	}
	p := s.Profiles.MattermostReply
	seal, err := readReplySeal(p, run.ID, "review")
	if err != nil || seal.Issued < m.CreatedAt.Unix() || seal.Issued < run.FinishedAt.Unix() || !e.verify(p.ReviewKey, seal, time.Now()) {
		return replyDenied()
	}
	return nil
}

func (s *Store) reviewStatement(ctx context.Context, q db.DBTX, r SessionRecord, run RunRecord, a agentcontract.Assignment, m MessageRecord, u DeliveryUpdate) (replyEvidence, error) {
	h := sha256.Sum256([]byte(m.Text))
	if u.TextSHA256 == nil || *u.TextSHA256 != hex.EncodeToString(h[:]) ||
		!s.replyProfile(a, r.Configuration) || run.NativeTurnID == nil || run.ExecutionStartedAt == nil ||
		run.FinishedAt == nil || run.CreatedAt.Before(a.Confirmation.ObservedAt.Truncate(time.Microsecond)) ||
		run.CreatedAt.Sub(a.Confirmation.ObservedAt) > 20*time.Minute || run.ExecutionStartedAt.Before(run.CreatedAt) ||
		run.FinishedAt.Before(*run.ExecutionStartedAt) || run.FinishedAt.After(time.Now()) ||
		run.Number != 1 || run.SessionID != r.ID || m.Text == "" {
		return replyEvidence{}, replyDenied()
	}
	// The database also has to agree with the signed isolation statement.
	rows, err := db.New(q).History(ctx, db.HistoryParams{SessionID: r.ID, Watermark: math.MaxInt64, FirstPage: true, PageLimit: 257})
	if err != nil || len(rows) == 0 || len(rows) > 256 {
		return replyEvidence{}, replyDenied()
	}
	var input uuid.UUID
	var final bool
	for _, row := range rows {
		if row.Type == "tool_call.updated" {
			// No action or source is available to public_text. A DM may only
			// use the personal Kord projection enforced by the isolated runtime.
			if a.MattermostReply.Mode != "author_dm" {
				return replyEvidence{}, replyDenied()
			}
			var t session.ToolCall
			if json.Unmarshal(row.Data, &t) != nil || t.RunID != run.ID || t.SessionID != r.ID || t.Name != "kord" || t.Status != "completed" {
				return replyEvidence{}, replyDenied()
			}
			continue
		}
		var item session.Message
		if row.Type != "message.updated" || json.Unmarshal(row.Data, &item) != nil || item.RunID != run.ID || item.SessionID != r.ID || item.Error != nil {
			return replyEvidence{}, replyDenied()
		}
		switch {
		case item.Role == "user" && input == uuid.Nil && item.Text == a.Text && item.DeliveryStatus != nil && *item.DeliveryStatus == "delivered":
			input = item.ID
		case item.Role == "assistant" && item.Kind != nil && *item.Kind == "progress":
		case item.Role == "assistant" && item.ID == m.ID && item.Text == m.Text && !final:
			final = true
		default:
			return replyEvidence{}, replyDenied()
		}
	}
	if input == uuid.Nil || !final {
		return replyEvidence{}, replyDenied()
	}
	start, err := db.New(q).FindOperation(ctx, db.FindOperationParams{SessionID: r.ID, RunID: &run.ID, MessageID: &input, Kind: "start"})
	var params struct {
		Reply *ReplyLaunch `json:"reply"`
	}
	var result struct {
		Turn string `json:"turn_id"`
	}
	if err != nil || start.Status != "confirmed" || json.Unmarshal(start.Parameters, &params) != nil || params.Reply == nil ||
		json.Unmarshal(start.Result, &result) != nil || result.Turn == "" || result.Turn != *run.NativeTurnID {
		return replyEvidence{}, replyDenied()
	}
	p := s.Profiles.MattermostReply
	e := expectedReply(a, r, run.ID, params.Reply.Sandbox)
	if !e.verify(p.IsolationKey, params.Reply.Isolation, *run.ExecutionStartedAt) || params.Reply.Isolation.Until <= run.FinishedAt.Unix() {
		return replyEvidence{}, replyDenied()
	}
	e.Final, e.Text = m.ID, m.Text
	e.Purpose = "orpheus.mm.v1/review/author-only"
	if a.MattermostReply.Mode == "public_text" {
		e.Purpose = "orpheus.mm.v1/review/allowed-for-everyone"
	}
	return e, nil
}
