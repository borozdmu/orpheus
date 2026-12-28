//go:build integration

package store

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
)

// Simulate the worker journal in a real tenant database. The assignment is
// synthetic, not an operator enrollment. Exercise the extra snapshot read.
func groupExecution(t *testing.T, agent, connector, kind string) (*Store, servicecredentials.State, agentcontract.Assignment) {
	t.Helper()
	ctx := t.Context()
	s := fixture(t)
	s.Profiles.Services = map[string]config.Service{"kord": {Name: "kord"}}
	state, a := groupRunFacts(t, SessionRecord{ID: uuid.New()}, RunRecord{Run: session.Run{ID: uuid.New()}}, agent, connector, kind)
	p := state.ScheduleProof
	req := request()
	req.Key = p.Key
	req.Create.AllowMultipleRuns = false
	req.Create.Configuration.Sandbox = session.SandboxInput{Template: "codex", Services: []string{"kord"}}
	req.Create.Namespace = new("schedule")
	req.Create.ExternalKey = &a.Delivery.Thread
	at := "2026-01-02T03:04:05Z"
	meta := map[string]any{"source": "orpheus_space", "schedule_id": a.ScheduledText.ScheduleID, "occurrence_id": a.ScheduledText.OccurrenceID, "scheduled_at": at}
	contextData, err := json.Marshal(map[string]any{"schedule_id": a.ScheduledText.ScheduleID, "occurrence_id": a.ScheduledText.OccurrenceID, "owner_email": "example@example.invalid", "scheduled_at": at, "workspace": p.Binding.WorkspaceID, "agent": p.Binding.GenerationID, "binding_id": uuid.NewString(), "schedule_revision": 1, "version": "private-v1"})
	if err != nil {
		t.Fatal(err)
	}
	req.Create.Env = map[string]string{"ORPHEUS_SPACE_CONTEXT": string(contextData)}
	payload, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	req.Create.Messages = []session.TextMessage{{Text: a.Text, ExternalKey: new(p.Key.String()), Metadata: payload}}
	accepted, err := s.Accept(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	p.SessionID, p.RunID = accepted.SessionID, accepted.RunID
	rec := mustSession(t, s, p.SessionID)
	p.SessionConfigSHA256, err = scheduleSessionConfigDigest(rec)
	if err != nil {
		t.Fatal(err)
	}
	launch := uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.Pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE sessions SET sandbox_id='Box-Exact',sandbox_state='ready',launch_id=$1,process_id=17,thread_id='thread' WHERE id=$2", launch, p.SessionID)
	exec("UPDATE runs SET native_turn_id='turn',execution_started_at=now(),finished_at=now(),status='completed' WHERE id=$1", p.RunID)
	exec("UPDATE messages SET delivery_status='delivered' WHERE id=$1", accepted.MessageID)
	exec(`INSERT INTO operations (id,session_id,run_id,kind,status,attempted_at,created_at,deadline_at,message_id,parameters,result) VALUES
  ($3,$1,$2,'sandbox_create','confirmed',now(),now()-interval '4s',now()+interval '1 minute',NULL,'{}','{"sandbox_id":"Box-Exact","adopted":true}'),
  ($4,$1,$2,'launch','confirmed',now(),now()-interval '3s',NULL,NULL,'{}','{"pid":17,"initialized":true}'),
  ($5,$1,$2,'thread','confirmed',now(),now()-interval '2s',NULL,NULL,'{}','{"id":"thread"}'),
  ($6,$1,$2,'start','confirmed',now(),now()-interval '1s',NULL,$7,'{"thread_id":"thread","turn_id":null,"previous_turns":[],"previous_items":[]}','{"turn_id":"turn"}')`,
		p.SessionID, p.RunID, uuid.New(), launch, uuid.New(), uuid.New(), accepted.MessageID)
	return s, state, a
}

func TestGroupExecutionSnapshot(t *testing.T) {
	for _, tc := range []struct{ agent, connector, kind string }{{"devkord", "telegram", "telegram-managed"}, {"devkord", "mattermost", "P"}, {"finance", "mattermost", "G"}} {
		t.Run(tc.agent+"/"+tc.connector, func(t *testing.T) {
			s, state, a := groupExecution(t, tc.agent, tc.connector, tc.kind)
			p := state.ScheduleProof
			ctx := t.Context()
			read := func(tx pgx.Tx, want bool) {
				t.Helper()
				rec, err := GetSession(ctx, tx, p.SessionID, false)
				if err != nil {
					t.Fatal(err)
				}
				run, err := GetRun(ctx, tx, p.SessionID, p.RunID)
				if err != nil {
					t.Fatal(err)
				}
				if !freshKordGroupRun(rec, run, state, a) {
					t.Fatal("unexpected admission shape")
				}
				group, err := s.completedGroupRun(ctx, tx, rec, run, p, a)
				if err != nil || (group != nil) != want {
					t.Fatalf("evidence present=%t want=%t err=%v", group != nil, want, err)
				}
				if group != nil && (!group.NewSession || group.Services != [1]string{"kord"} || group.SessionConfigSHA256 != p.SessionConfigSHA256 || group.SandboxIDSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte("Box-Exact")))) {
					t.Fatal("incorrect group evidence")
				}
			}
			snapshot := func(want bool) {
				t.Helper()
				if err := s.Snapshot(ctx, func(tx pgx.Tx) error { read(tx, want); return nil }); err != nil {
					t.Fatal(err)
				}
			}
			snapshot(true)
			for name, query := range map[string]string{
				"missing-id":        "UPDATE sessions SET sandbox_id=NULL",
				"replaced":          "UPDATE sessions SET sandbox_id='replacement'",
				"unexpected-env":    "UPDATE runs SET env_names=ARRAY['OTHER']",
				"env-from":          "UPDATE runs SET env_from=ARRAY['OTHER']",
				"missing-env":       "UPDATE runs SET env_ciphertext=NULL",
				"foreign-env":       "UPDATE runs SET env_ciphertext='invalid'",
				"legacy":            "UPDATE operations SET run_id=NULL WHERE kind='sandbox_create'",
				"discovered":        "UPDATE operations SET check_attempts=1 WHERE kind='sandbox_create'",
				"wrong-owner":       "UPDATE sessions SET external_key='other'",
				"unknown-state":     "UPDATE sessions SET sandbox_state='unavailable'",
				"missing-create":    "DELETE FROM operations WHERE kind='sandbox_create'",
				"not-adopted":       `UPDATE operations SET result='{"sandbox_id":"Box-Exact"}' WHERE kind='sandbox_create'`,
				"conflict":          `UPDATE operations SET first_error='{"code":"multiple_matches"}' WHERE kind='sandbox_create'`,
				"missing-start":     "DELETE FROM operations WHERE kind='start'",
				"different-thread":  "UPDATE sessions SET thread_id='previous'",
				"different-turn":    "UPDATE runs SET native_turn_id='other'",
				"different-process": "UPDATE sessions SET process_id=18",
				"no-ack":            "UPDATE operations SET status='uncertain' WHERE kind='launch'",
				"reused":            `UPDATE operations SET parameters='{"thread_id":"thread","previous_turns":["old"],"previous_items":[]}' WHERE kind='start'`,
				"input":             "UPDATE messages SET text='replaced' WHERE role='user'",
			} {
				t.Run(name, func(t *testing.T) {
					tx, err := s.Pool.Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = tx.Rollback(ctx) }()
					if _, err := tx.Exec(ctx, query); err != nil {
						t.Fatal(err)
					}
					read(tx, false)
				})
			}
			if _, err := s.Pool.Exec(ctx, `INSERT INTO operations(id,session_id,run_id,kind,status,parameters) VALUES($1,$2,$3,'sandbox_delete','confirmed','"Box-Exact"')`, uuid.New(), p.SessionID, p.RunID); err != nil {
				t.Fatal(err)
			}
			if err := s.Snapshot(ctx, func(tx pgx.Tx) error {
				read(tx, true)
				if _, err := s.Pool.Exec(ctx, "INSERT INTO operations(id,session_id,run_id,kind) VALUES($1,$2,$3,'sandbox_create')", uuid.New(), p.SessionID, p.RunID); err != nil {
					return err
				}
				read(tx, true)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			snapshot(false)
		})
	}
}
