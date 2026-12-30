package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// Input belongs to the independent operator, never to the model or receiver.
// No text, signing material, access token or executable path in the decision.
type replyApproval struct {
	Invocation, Session, Run uuid.UUID
	Author                   agentcontract.Principal
	Destination              agentcontract.Route
	Mode, QuestionSHA256     string
	Issued, Until            int64
	Environment              *isolationDecision
	Answer                   *answerDecision
}
type isolationDecision struct {
	Operation           uuid.UUID
	Sandbox, TemplateID string
}
type answerDecision struct {
	Final                uuid.UUID
	TextSHA256, Audience string
}
type ReplyObserver interface {
	ReplyEnvironment(context.Context, string, string, string, string, []string, time.Time, int64) bool
}

func exactHash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func (s *Store) decisionStatement(ctx context.Context, q db.DBTX, d replyApproval, observer ReplyObserver) (replyEvidence, error) {
	var empty replyEvidence
	now := time.Now().Unix()
	if d.Session == uuid.Nil || d.Run == uuid.Nil || d.Invocation == uuid.Nil || d.Issued <= 0 || d.Issued > now ||
		d.Until <= now || d.Until-d.Issued > 1200 || (d.Environment == nil) == (d.Answer == nil) {
		return empty, replyDenied()
	}
	record, err := GetSession(ctx, q, d.Session, false)
	if err != nil || record.ID != d.Session || record.AllowMultipleRuns || record.Namespace == nil || *record.Namespace != "mattermost/"+agentcontract.CounselWorkflow || record.ExternalKey == nil {
		return empty, replyDenied()
	}
	run, err := GetRun(ctx, q, d.Session, d.Run)
	if err != nil || run.SessionID != d.Session || run.ID != d.Run || run.Number != 1 || run.CreatedAt.IsZero() || run.CreatedAt.Unix() > d.Issued || run.CancelRequestedAt != nil || run.StopReason != nil || run.Error != nil || run.AgentError != nil {
		return empty, replyDenied()
	}
	row, err := db.New(q).GetServiceCredentials(ctx, d.Run)
	var access session.AccessContext
	if err != nil || row.InvocationID != d.Invocation || row.RunID != d.Run || json.Unmarshal(row.AccessContext, &access) != nil || access.Validate() != nil || access.Assignment == nil || access.InvocationID != d.Invocation {
		return empty, replyDenied()
	}
	a, err := agentcontract.Decode(*access.Assignment)
	cfg := s.Profiles.Services["kord"].ProviderFor(&access)
	if err != nil || cfg == nil || a.MattermostReply == nil || a.InvocationID != d.Invocation || a.Author != d.Author || a.Delivery != d.Destination ||
		a.MattermostReply.Mode != d.Mode || exactHash(a.Text) != d.QuestionSHA256 || sourceKey(a) != *record.ExternalKey ||
		!s.replyProfile(a, record.Configuration) || !s.deliveryBinding(*cfg, access, a) {
		return empty, replyDenied()
	}
	if box := d.Environment; box != nil {
		if observer == nil || row.RevokedAt != nil || row.RevocationRetryAt != nil || box.TemplateID == "" || box.TemplateID != s.Profiles.MattermostReply.TemplateID || run.Status != session.Starting || run.ExecutionStartedAt != nil || run.NativeTurnID != nil || run.FinalMessageID != nil || run.FinishedAt != nil ||
			record.SandboxID == nil || *record.SandboxID != box.Sandbox || box.Sandbox == "" || record.SandboxState != "ready" || record.SandboxError != nil ||
			record.ProcessID != nil || record.LaunchID != nil || record.ThreadID != nil || record.Workspace != nil || record.HistoryPath != nil || box.Operation == uuid.Nil ||
			s.CredentialClient.VerifyAssignment(*cfg, a) != nil {
			return empty, replyDenied()
		}
		op, err := db.New(q).CurrentSandboxCreate(ctx, db.CurrentSandboxCreateParams{SessionID: d.Session, ID: d.Run})
		var result struct {
			ID      string `json:"sandbox_id"`
			Adopted bool   `json:"adopted"`
		}
		if err != nil || op.Kind != "sandbox_create" || op.ID != box.Operation || op.SessionID != d.Session || op.RunID == nil || *op.RunID != d.Run ||
			op.Status != "confirmed" || op.AttemptedAt == nil || op.AttemptedAt.Before(op.CreatedAt) || op.AttemptedAt.Unix() > d.Issued || op.AbandonedAt != nil || op.CreatedAt.Before(run.CreatedAt) || op.CreatedAt.Unix() > d.Issued ||
			json.Unmarshal(op.Result, &result) != nil || !result.Adopted || result.ID != box.Sandbox ||
			!observer.ReplyEnvironment(ctx, box.Sandbox, d.Session.String(), op.ID.String(), box.TemplateID, s.Profiles.MattermostReply.Targets(record.Configuration.Credentials.BaseURL, d.Mode), *op.AttemptedAt, d.Until) {
			return empty, replyDenied()
		}
		return expectedReply(a, record, d.Run, box.Sandbox), nil
	}
	answer := d.Answer
	audienceMatches := d.Mode == "public_text" && answer.Audience == "allowed-for-everyone" ||
		d.Mode == "author_dm" && answer.Audience == "author-only"
	if run.Status != session.Completed || run.FinalMessageID == nil || answer.Final == uuid.Nil || *run.FinalMessageID != answer.Final ||
		run.FinishedAt == nil || run.FinishedAt.Unix() > d.Issued ||
		!audienceMatches {
		return empty, replyDenied()
	}
	m, err := GetMessage(ctx, q, answer.Final)
	if err != nil || m.ID != answer.Final || m.SessionID != d.Session || m.RunID != d.Run || m.Kind == nil || *m.Kind != "answer" || m.Role != "assistant" || m.Error != nil || m.CreatedAt.IsZero() || m.CreatedAt.Unix() > d.Issued || exactHash(m.Text) != answer.TextSHA256 {
		return empty, replyDenied()
	}
	part := replyPart(a, d.Session, d.Run, answer.Final)
	if _, err = db.New(q).FindOperation(ctx, db.FindOperationParams{SessionID: d.Session, RunID: &d.Run, Kind: deliveryPrefix + part}); !errors.Is(err, pgx.ErrNoRows) {
		return empty, replyDenied()
	}
	return s.reviewStatement(ctx, q, record, run, a, m, DeliveryUpdate{TextSHA256: &answer.TextSHA256})
}

// Reconstruct the document twice. No ambient grant, reusable credential,
// decision from the caller alone or application-held key can release an answer.
func (s *Store) ApproveCounsel(ctx context.Context, in io.Reader, observer ReplyObserver, sign func(ed25519.PublicKey, []byte) ([]byte, error)) error {
	var d replyApproval
	raw, err := io.ReadAll(io.LimitReader(in, 4097))
	if err != nil || len(raw) > 4096 || jsonv2.Unmarshal(raw, &d, jsonv2.RejectUnknownMembers(true)) != nil {
		return replyDenied()
	}
	return s.approveCounsel(ctx, s.Pool, d, observer, sign)
}
func (s *Store) approveCounsel(ctx context.Context, q db.DBTX, d replyApproval, observer ReplyObserver, sign func(ed25519.PublicKey, []byte) ([]byte, error)) error {
	p := s.Profiles.MattermostReply
	if !p.Valid() || sign == nil || (d.Environment != nil) != (observer != nil) {
		return replyDenied()
	}
	kind, key := "review", p.ReviewKey
	if observer != nil {
		kind, key = "isolation", p.IsolationKey
	}
	pub, err := base64.StdEncoding.Strict().DecodeString(key)
	if err != nil {
		return replyDenied()
	}
	root, err := os.OpenRoot(p.Evidence)
	if err != nil {
		return replyDenied()
	}
	defer func() { _ = root.Close() }()
	name := d.Run.String() + "." + kind + ".json"
	if _, err = root.Lstat(name); !os.IsNotExist(err) {
		return replyDenied()
	}
	e, err := s.decisionStatement(ctx, q, d, observer)
	if err != nil {
		return err
	}
	e.Issued, e.Until = d.Issued, d.Until
	raw, err := json.Marshal(e)
	if err != nil || ctx.Err() != nil || time.Now().Unix() >= d.Until {
		return replyDenied()
	}
	sig, err := sign(pub, raw)
	if err != nil {
		return replyDenied()
	}
	seal := replySeal{Issued: d.Issued, Until: d.Until, Signature: sig}
	fresh, err := s.decisionStatement(ctx, q, d, observer)
	if err != nil || !fresh.verify(key, seal, time.Now()) || ctx.Err() != nil {
		return replyDenied()
	}
	b, err := json.Marshal(seal)
	if err != nil {
		return replyDenied()
	}
	return installDecision(root, name, b)
}

// Publish the complete seal without replacing an earlier decision.
func installDecision(root *os.Root, name string, raw []byte) error {
	suffix := make([]byte, 16)
	rand.Read(suffix)
	tmp := ".approval-" + hex.EncodeToString(suffix)
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(tmp) }()
	_, err = f.Write(raw)
	if err == nil {
		err = f.Chmod(0440)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return root.Link(tmp, name)
}
