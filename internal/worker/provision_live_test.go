//go:build live

package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"maps"
	"testing"
	"time"

	sdk "github.com/abox-dev/sdk/packages/go-sdk"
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

// Info reads current metadata by sandbox ID. It cannot certify a provider audit event.
func sameCreation(a session.Acceptance, created string, info *sdk.SandboxInfo, op db.Operation, adopted bool) bool {
	if created == "" || info == nil || info.SandboxID != created || info.Metadata == nil {
		return false
	}
	if op.Kind != "sandbox_create" || op.Status != "confirmed" || op.ID == uuid.Nil ||
		a.SessionID == uuid.Nil || op.SessionID != a.SessionID ||
		a.RunID == uuid.Nil || op.RunID == nil || *op.RunID != a.RunID {
		return false
	}
	result, err := decodeResult(op)
	if err != nil || result.SandboxID != created || result.Adopted != adopted || (op.AbandonedAt != nil) == adopted {
		return false
	}
	return (*info.Metadata)["orpheus_operation_id"] == op.ID.String() &&
		(*info.Metadata)["orpheus_session_id"] == op.SessionID.String()
}

func checkCreation(t *testing.T, ctx context.Context, s *store.Store, a session.Acceptance, client *sdk.Client, created string, adopted bool) db.Operation {
	t.Helper()
	op, err := db.New(s.Pool).CurrentSandboxCreate(ctx, db.CurrentSandboxCreateParams{SessionID: a.SessionID, ID: a.RunID})
	if err != nil {
		t.Fatal("creation journal unavailable")
	}
	info, err := client.Sandboxes.Info(ctx, created)
	if err != nil {
		t.Fatal("sandbox record unavailable")
	}
	if !sameCreation(a, created, info, op, adopted) {
		t.Fatal("creation records missing or inconsistent")
	}
	return op
}

// Keep identifiers in memory only. These tests run serially.
func captureCreationLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	previous, writer, flags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(previous)
		log.SetOutput(writer)
		log.SetFlags(flags)
	})
	var buf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	return &buf
}

func loggedLostCreation(buf *bytes.Buffer, op db.Operation) bool {
	events := json.NewDecoder(buf)
	for events.More() {
		var event struct {
			Message   string `json:"msg"`
			Session   string `json:"session_id"`
			Operation string `json:"operation_id"`
		}
		if events.Decode(&event) != nil {
			return false
		}
		if event.Message == "Sandbox operation unresolved" && event.Operation == op.ID.String() && event.Session == op.SessionID.String() {
			return true
		}
	}
	return false
}

// Exercise only the join, without a platform, worker, database or credentials.
func TestProvisionEvidence(t *testing.T) {
	a := session.Acceptance{SessionID: uuid.UUID{1}, RunID: uuid.UUID{2}}
	op := db.Operation{ID: uuid.UUID{3}, SessionID: a.SessionID, RunID: &a.RunID, Kind: "sandbox_create",
		Status: "confirmed", Result: json.RawMessage(`{"sandbox_id":"one","adopted":true}`)}
	var info sdk.SandboxInfo
	if err := json.Unmarshal([]byte(`{"sandboxID":"one","metadata":{
		"orpheus_session_id":"01000000-0000-0000-0000-000000000000",
		"orpheus_operation_id":"03000000-0000-0000-0000-000000000000"}}`), &info); err != nil {
		t.Fatal("invalid fixture")
	}
	t.Run("adopted", func(t *testing.T) {
		if !sameCreation(a, "one", &info, op, true) {
			t.Fatal("matching creation rejected")
		}
	})
	t.Run("abandoned", func(t *testing.T) {
		late := op
		late.Result, late.AbandonedAt = json.RawMessage(`{"sandbox_id":"one"}`), new(time.Now())
		if !sameCreation(a, "one", &info, late, false) || sameCreation(a, "one", &info, late, true) {
			t.Fatal("unexpected adoption")
		}
	})
	for _, field := range []string{"orpheus_operation_id", "orpheus_session_id"} {
		t.Run(field, func(t *testing.T) {
			other := info
			other.Metadata = new(maps.Clone(*info.Metadata))
			(*other.Metadata)[field] = uuid.UUID{4}.String()
			if sameCreation(a, "one", &other, op, true) {
				t.Fatal("mismatched provider metadata accepted")
			}
		})
	}
	t.Run("missing_metadata", func(t *testing.T) {
		if sameCreation(a, "one", &sdk.SandboxInfo{SandboxID: "one"}, op, true) {
			t.Fatal("missing provider metadata accepted")
		}
	})
	t.Run("different_sandbox", func(t *testing.T) {
		other := info
		other.SandboxID = "two"
		if sameCreation(a, "one", &other, op, true) {
			t.Fatal("another sandbox accepted")
		}
	})
	t.Run("different_run", func(t *testing.T) {
		other := op
		other.RunID = &uuid.UUID{4}
		if sameCreation(a, "one", &info, other, true) {
			t.Fatal("another run accepted")
		}
	})
	t.Run("different_journal_result", func(t *testing.T) {
		other := op
		other.Result = json.RawMessage(`{"sandbox_id":"two","adopted":true}`)
		if sameCreation(a, "one", &info, other, true) {
			t.Fatal("another recorded sandbox accepted")
		}
	})
	t.Run("worker_event", func(t *testing.T) {
		events := captureCreationLog(t)
		write := func(sid, oid uuid.UUID) {
			slog.WarnContext(t.Context(), "Sandbox operation unresolved", "session_id", sid, "operation_id", oid)
		}
		write(op.SessionID, uuid.UUID{4})
		write(uuid.UUID{4}, op.ID)
		if loggedLostCreation(events, op) {
			t.Fatal("identities from different events accepted")
		}
		write(op.SessionID, op.ID)
		if !loggedLostCreation(events, op) {
			t.Fatal("matching event rejected")
		}
	})
}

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
			captureCreationLog(t)
			platform, err := agentbox.New()
			if err != nil {
				t.Fatal("platform configuration failed")
			}
			client, err := sdk.NewClient()
			if err != nil {
				t.Fatal("sandbox reader configuration failed")
			}
			cipher, err := secret.New(base64.URLEncoding.EncodeToString(make([]byte, 32)))
			if err != nil {
				t.Fatal("fixture setup failed")
			}
			s := &store.Store{Pool: testutil.Database(t), Settings: config.DefaultSettings(), Cipher: cipher, Profiles: config.Profiles{Templates: map[string]config.Template{"codex": {}}, Profiles: map[string]config.Profile{"live": {Harness: "codex", Model: new("fixture"), Auth: config.Auth{Mode: "api_key", APIKeyEnv: "OPENAI_API_KEY"}}}}}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			a, err := s.Accept(ctx, store.Admission{Key: uuid.New(), Create: &session.CreateSession{Configuration: session.ConfigurationInput{Agent: session.AgentInput{Profile: "live"}, Sandbox: session.SandboxInput{Template: "codex"}, Limits: session.Limits{RunTimeoutSeconds: 60}}, Messages: []session.TextMessage{{Text: "isolated provision cancellation"}}}})
			if err != nil {
				t.Fatal("admission failed")
			}
			now := time.Now().UTC()
			p := &liveLateCreate{Platform: platform}
			t.Cleanup(func() {
				if p.created != "" {
					cleanup, done := context.WithTimeout(context.Background(), 30*time.Second)
					defer done()
					if err := platform.Delete(cleanup, p.created); err != nil && !errors.Is(err, harness.ErrNotFound) {
						t.Error("sandbox cleanup failed")
					}
				}
			})
			p.afterCreate = func() {
				if stop == "cancel" {
					if _, err := s.Cancel(ctx, a.SessionID, a.RunID); err != nil {
						t.Fatal("cancellation failed")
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
				t.Fatal("creation tick failed")
			}
			run, err := s.Run(ctx, a.SessionID, a.RunID)
			want := session.Cancelled
			if stop == "deadline" {
				want = session.Failed
			}
			if err != nil || run.Status != want || p.created == "" {
				t.Fatal("unexpected late creation outcome")
			}
			// The next tick deletes the abandoned sandbox.
			checkCreation(t, ctx, s, a, client, p.created, false)
			if err := e.Tick(ctx); err != nil {
				t.Fatal("cleanup tick failed")
			}
			if _, err := platform.Info(ctx, p.created); !errors.Is(err, harness.ErrNotFound) {
				t.Fatal("late sandbox removal unconfirmed")
			}
			p.created = ""
			t.Log("agentbox_info=matched operations=matched operation=matched session=matched sandbox=matched adopted=false removed=true provider_audit=unverified")
		})
	}
}
