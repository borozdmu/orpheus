//go:build live

package worker

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/agentbox"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/secret"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
	"github.com/orpheus-agents/orpheus/internal/store/db"
	"github.com/orpheus-agents/orpheus/internal/testutil"
)

type liveLateCreate struct {
	harness.Platform
	created     string
	afterCreate func()
}

func (p *liveLateCreate) Create(ctx context.Context, template string, timeout time.Duration, metadata map[string]string) (harness.Sandbox, error) {
	if p.created != "" {
		return nil, errors.New("duplicate creation")
	}
	box, err := p.Platform.Create(ctx, template, timeout, metadata)
	if err != nil {
		return nil, err
	}
	p.created = box.ID()
	p.afterCreate()
	return box, nil
}

// Interrupt only the test worker between real creation and adoption. No model
// should be started and only the sandbox allocated by this test can be removed.
func TestLiveLateCreate(t *testing.T) {
	for _, stop := range []string{"cancel", "deadline"} {
		t.Run(stop, func(t *testing.T) {
			platform, err := agentbox.New()
			if err != nil {
				t.Fatal(err)
			}
			cipher, err := secret.New(base64.URLEncoding.EncodeToString(make([]byte, 32)))
			if err != nil {
				t.Fatal(err)
			}
			s := &store.Store{Pool: testutil.Database(t), Settings: config.DefaultSettings(), Cipher: cipher, Profiles: config.Profiles{Templates: map[string]config.Template{"codex": {}}, Profiles: map[string]config.Profile{"live": {Harness: "codex", Model: new("fixture"), Auth: config.Auth{Mode: "api_key", APIKeyEnv: "OPENAI_API_KEY"}}}}}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			a, err := s.Accept(ctx, store.Admission{Key: uuid.New(), Create: &session.CreateSession{Configuration: session.ConfigurationInput{Agent: session.AgentInput{Profile: "live"}, Sandbox: session.SandboxInput{Template: "codex"}, Limits: session.Limits{RunTimeoutSeconds: 60}}, Messages: []session.TextMessage{{Text: "isolated provision cancellation"}}}})
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			p := &liveLateCreate{Platform: platform}
			t.Cleanup(func() {
				if p.created != "" {
					cleanup, done := context.WithTimeout(context.Background(), 30*time.Second)
					defer done()
					if err := platform.Delete(cleanup, p.created); err != nil && !errors.Is(err, harness.ErrNotFound) {
						t.Error(err)
					}
				}
			})
			p.afterCreate = func() {
				if stop == "cancel" {
					if _, err := s.Cancel(ctx, a.SessionID, a.RunID); err != nil {
						t.Fatal(err)
					}
				} else {
					now = now.Add(3 * time.Minute)
				}
			}
			e := NewExecutor(a.SessionID, s, p)
			e.clock = func() time.Time { return now }
			e.NewDriver = func(harness.Sandbox) harness.Driver { t.Fatal("late creation started work"); return nil }
			defer e.Disconnect()
			if err := e.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			run, err := s.Run(ctx, a.SessionID, a.RunID)
			want := session.Cancelled
			if stop == "deadline" {
				want = session.Failed
			}
			if err != nil || run.Status != want || p.created == "" {
				t.Fatal(run.Status, err)
			}
			op, err := db.New(s.Pool).CurrentSandboxCreate(ctx, db.CurrentSandboxCreateParams{SessionID: a.SessionID, ID: a.RunID})
			if err != nil {
				t.Fatal(err)
			}
			result, err := decodeResult(op)
			if err != nil || result.Adopted || result.SandboxID != p.created {
				t.Fatal("incorrect late resource binding", err)
			}
			if err := e.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := platform.Info(ctx, p.created); !errors.Is(err, harness.ErrNotFound) {
				t.Fatal("late sandbox was not removed", err)
			}
			p.created = ""
		})
	}
}
