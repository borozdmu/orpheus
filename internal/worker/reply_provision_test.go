package worker

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/store"
)

type replyPlatform struct {
	harness.Platform
	ordinary int
	allowed  []string
}

func (p *replyPlatform) Create(context.Context, string, time.Duration, map[string]string) (harness.Sandbox, error) {
	p.ordinary++
	return nil, harness.ErrRejected
}
func (p *replyPlatform) CreateReply(_ context.Context, _ string, _ time.Duration, metadata map[string]string, targets []string) (harness.Sandbox, error) {
	if metadata["orpheus_operation_id"] != "" && metadata["orpheus_session_id"] != "" {
		p.allowed = targets
	}
	return nil, harness.ErrRejected
}
func TestCounselProvision(t *testing.T) {
	b := make([]byte, 32)
	policy := &config.ReplyPolicy{Source: "source", Profile: "profile", Template: "selected", TemplateID: "pinned", Evidence: t.TempDir(), IsolationKey: base64.StdEncoding.EncodeToString(b)}
	b[0] = 1
	policy.ReviewKey = base64.StdEncoding.EncodeToString(b)
	p := &replyPlatform{}
	e := NewExecutor(uuid.New(), &store.Store{Profiles: config.Profiles{MattermostReply: policy}}, p)
	r := &store.SessionRecord{}
	r.Configuration.Public.Sandbox.Template = policy.Template
	r.Configuration.Credentials.BaseURL = "https://model.invalid/v1"
	check := func(mode string, want ...string) {
		t.Helper()
		e.replyMode = mode
		p.allowed = nil
		if _, err := e.createSandbox(t.Context(), r, uuid.New()); !errors.Is(err, harness.ErrRejected) || !slices.Equal(p.allowed, want) || p.ordinary != 0 {
			t.Fatal("unexpected fallback or targets", mode)
		}
	}
	check("public_text", "model.invalid")
	check("author_dm")
	policy.KordHost = "*.invalid"
	check("author_dm")
	policy.KordHost = "personal.invalid"
	check("author_dm", "model.invalid", "personal.invalid")
	check("public_text", "model.invalid")
	policy.TemplateID = ""
	check("public_text")
	policy.TemplateID = "pinned"
	r.Configuration.Credentials.BaseURL = "http://model.invalid"
	check("public_text")
	e.replyMode = ""
	_, _ = e.createSandbox(t.Context(), r, uuid.New())
	if p.ordinary != 1 {
		t.Fatal("ordinary provisioning changed")
	}
}
