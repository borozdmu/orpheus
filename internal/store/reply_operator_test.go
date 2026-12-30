package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

type testBox struct {
	calls int
	valid bool
}

func (o *testBox) ReplyEnvironment(_ context.Context, id, sid, op, template string, targets []string, created time.Time, until int64) bool {
	o.calls++
	return o.valid && id == "synthetic-box" && sid != "" && op != "" && template == "immutable" && len(targets) > 0 && targets[0] == "model.invalid" && until > created.Unix()
}

// Reuse the two signed assignments, SQLC rows and admission checks of TestCounselRestore.
func testOperator(t *testing.T, s Store, source *replyTx, r SessionRecord, a agentcontract.Assignment, key ed25519.PrivateKey, environment bool) {
	t.Helper()
	tx := *source
	p := *s.Profiles.MattermostReply
	p.Evidence = t.TempDir()
	s.Profiles.MattermostReply = &p
	ctx := t.Context()
	d := replyApproval{Session: tx.Run.SessionID, Run: tx.Run.ID, Invocation: a.InvocationID, Author: a.Author, Destination: a.Delivery, Mode: a.MattermostReply.Mode, QuestionSHA256: exactHash(a.Text), Issued: time.Now().Unix(), Until: time.Now().Unix() + 240}
	var observer ReplyObserver
	box := &testBox{valid: true}
	kind, pin := "review", p.ReviewKey
	if environment {
		observer = box
		kind, pin = "isolation", p.IsolationKey
		tx.Session = db.Session(r)
		tx.Session.SandboxID = new("synthetic-box")
		tx.Session.SandboxState = "ready"
		tx.Run.Status = session.Starting
		tx.Run.Number = 1
		tx.Run.FinalMessageID = nil
		tx.Creation = db.Operation{ID: uuid.New(), SessionID: d.Session, RunID: &tx.Run.ID, Kind: "sandbox_create", Status: "confirmed", CreatedAt: tx.Run.CreatedAt, AttemptedAt: &tx.Run.CreatedAt, Result: json.RawMessage(`{"sandbox_id":"synthetic-box","adopted":true}`)}
		d.Environment = &isolationDecision{Operation: tx.Creation.ID, Sandbox: "synthetic-box", TemplateID: "immutable"}
	} else {
		audience := "author-only"
		if d.Mode == "public_text" {
			audience = "allowed-for-everyone"
		}
		d.Answer = &answerDecision{Final: tx.Answer.ID, TextSHA256: exactHash(tx.Answer.Text), Audience: audience}
	}
	signs := 0
	sign := func(_ ed25519.PublicKey, b []byte) ([]byte, error) { signs++; return ed25519.Sign(key, b), nil }
	deny := func(wrong replyApproval) {
		t.Helper()
		if s.approveCounsel(ctx, &tx, wrong, observer, sign) == nil || signs != 0 {
			t.Fatal("unreviewed statement reached signer", kind)
		}
	}
	bad := d
	bad.Destination.Chat += "x"
	deny(bad)
	bad = d
	bad.QuestionSHA256 = exactHash(a.Text + " ")
	deny(bad)
	bad = d
	bad.Until = d.Issued + 1201
	deny(bad)
	if environment {
		d.Environment.TemplateID = "foreign"
		deny(d)
		d.Environment.TemplateID = "immutable"
		box.valid = false
		deny(d)
		box.valid = true
		tx.Creation.Status = "uncertain"
		deny(d)
		tx.Creation.Status = "confirmed"
		tx.Session.ProcessID = new(101)
		deny(d)
		tx.Session.ProcessID = nil
		tx.Row.RevokedAt = new(time.Now())
		deny(d)
		tx.Row.RevokedAt = nil
	} else {
		badAnswer := *d.Answer
		badAnswer.TextSHA256 = exactHash(tx.Answer.Text + " ")
		bad = d
		bad.Answer = &badAnswer
		deny(bad)
		badAnswer = *d.Answer
		badAnswer.Audience = "everyone"
		deny(bad)
		tx.Op = db.Operation{ID: uuid.New(), SessionID: d.Session, RunID: &tx.Run.ID, Status: "uncertain", Kind: deliveryPrefix + replyPart(a, d.Session, d.Run, d.Answer.Final)}
		deny(d)
		tx.Op = db.Operation{}
	}
	_, other, _ := ed25519.GenerateKey(nil)
	if s.approveCounsel(ctx, &tx, d, observer, func(_ ed25519.PublicKey, b []byte) ([]byte, error) { return ed25519.Sign(other, b), nil }) == nil {
		t.Fatal("other signer")
	}
	text := tx.Answer.Text
	if s.approveCounsel(ctx, &tx, d, observer, func(_ ed25519.PublicKey, b []byte) ([]byte, error) {
		box.valid = false
		tx.Answer.Text += " "
		return ed25519.Sign(key, b), nil
	}) == nil {
		t.Fatal("state changed while signing")
	}
	box.valid = true
	tx.Answer.Text = text
	if err := s.approveCounsel(ctx, &tx, d, observer, sign); err != nil {
		t.Fatal(kind, err)
	}
	seal, err := readReplySeal(&p, d.Run, kind)
	e, check := s.decisionStatement(ctx, &tx, d, observer)
	if err != nil || check != nil || !e.verify(pin, seal, time.Now()) || s.approveCounsel(ctx, &tx, d, observer, sign) == nil || signs != 1 || tx.Claims != 0 {
		t.Fatal("invalid or duplicate decision", kind)
	}
}
