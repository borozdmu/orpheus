//go:build integration

package worker

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"testing"
	"time"

	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestAgentBoxContinuityLostCreate(t *testing.T) {
	s, box, a, e := setup(t)
	box.lostCreate = true
	p := &provisionRemote{remote: box}
	e.Platform = p
	now := time.Now().UTC()
	e.clock = func() time.Time { return now }
	tick(t, e)
	first := provisionOperation(t, s, a)
	if first.Status != "uncertain" || first.NextCheckAt == nil || box.starts != 0 {
		t.Fatal("expected an unacknowledged create")
	}
	now = *first.NextCheckAt
	tick(t, e) // Empty list while the new sandbox is becoming visible.
	next := provisionOperation(t, s, a)
	if next.NextCheckAt == nil || box.creates != 1 || box.starts != 0 {
		t.Fatal("empty list must not cause another create")
	}
	e.Disconnect()
	resumed := executor(a.SessionID, s, box)
	t.Cleanup(resumed.Disconnect)
	resumed.Platform = p
	now = *next.NextCheckAt
	resumed.clock = func() time.Time { return now }
	// The same ID occurs on two list pages as the sandbox changes state.
	box.state = "paused"
	p.found = []string{box.ID(), box.ID()}
	tick(t, resumed)
	o := provisionOperation(t, s, a)
	result, err := decodeResult(o)
	if err != nil || o.ID != first.ID || !o.DeadlineAt.Equal(*first.DeadlineAt) ||
		!result.Adopted || result.SandboxID != box.ID() || box.creates != 1 || box.resumes != 1 ||
		box.starts != 1 || box.deletes != 0 || p.findCalls != 2 {
		t.Fatalf("adopted=%t create=%d connect=%d start=%d delete=%d search=%d err=%v",
			result.Adopted, box.creates, box.resumes, box.starts, box.deletes, p.findCalls, err)
	}
	for _, meta := range p.seen {
		if !maps.Equal(meta, map[string]string{"orpheus_session_id": a.SessionID.String(), "orpheus_operation_id": first.ID.String()}) {
			t.Fatal("changed session or create identity")
		}
	}
	complete(box)
	tick(t, resumed)
	run, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || run.Status != session.Completed || run.FinalMessage == nil || run.FinalMessage.Text != "DONE" {
		t.Fatal(run.Status, err)
	}
}

func TestAgentBoxContinuityInterruptedRun(t *testing.T) {
	for _, outcome := range []string{"running", "completed_offline", "failed_offline", "incomplete_exit"} {
		t.Run(outcome, func(t *testing.T) {
			ctx := t.Context()
			s, box, a, e := setupHooks(t, true, false)
			deadlineTokenFiles(box.remote)
			now := time.Now().UTC()
			access := workerCredentials(t, s, a, servicecredentials.Grant{
				CredentialID: "test", ScopeKey: "test", AccessToken: "fixture",
				ExpiresAt: now.Add(4 * time.Minute), RunExpiresAt: now.Add(15 * time.Minute),
			}, deadlineProviderConfig())
			tickUntil(t, e, func() bool { return box.starts == 1 })
			const draft = "/home/template/workspace/draft"
			body := []byte("first step\x00")
			if err := box.Write(ctx, draft, body); err != nil {
				t.Fatal(err)
			}
			box.turns[0].Items = append(box.turns[0].Items, harness.Item{
				NativeID: "saved", Type: "tool", Index: 1, Name: "write", Status: "completed",
				Input: json.RawMessage(`"draft"`), Result: json.RawMessage(`{"type":"text","text":"saved","original_bytes":5}`), Completeness: "complete",
			})
			tick(t, e)
			before, err := s.History(ctx, a.SessionID, &a.RunID, 10, "", nil)
			if err != nil || len(before.Items) != 2 || before.Items[1].ToolCall == nil || before.Items[1].ToolCall.Status != "completed" {
				t.Fatal("missing saved step", err)
			}
			box.snapshotError = errors.New("connection lost")
			if err := e.Tick(ctx); !errors.Is(err, box.snapshotError) {
				t.Fatal("expected observation outage", err)
			}
			e.Disconnect()
			box.snapshotError = nil
			box.state = "paused"
			if outcome != "running" {
				box.processes = nil
			}
			want := session.Completed
			switch outcome {
			case "completed_offline":
				complete(box.remote)
			case "failed_offline":
				box.turns[0].Status = session.Failed
				box.turns[0].ErrorCode = "authentication_failed"
				want = session.Failed
			case "incomplete_exit":
				want = session.Failed
			}
			tick(t, e)
			if outcome == "running" {
				if box.attaches != 1 || box.starts != 1 {
					t.Fatal("did not attach to the same turn")
				}
				complete(box.remote)
			}
			tickUntil(t, e, func() bool {
				run, err := s.Run(ctx, a.SessionID, a.RunID)
				return err == nil && run.Status.Terminal()
			})
			run, err := s.Run(ctx, a.SessionID, a.RunID)
			if err != nil || run.Status != want || run.AgentStatus == nil || *run.AgentStatus != want ||
				len(box.invoked) != 3 || box.hookEnv[2]["ORPHEUS_AGENT_STATUS"] != string(want) ||
				len(run.Hooks) != 3 || run.Hooks[2].Status != "completed" {
				t.Fatalf("status=%s want=%s error=%v hooks=%d err=%v", run.Status, want, run.Error, len(box.invoked), err)
			}
			if want == session.Completed && (run.FinalMessage == nil || run.FinalMessage.Text != "DONE") {
				t.Fatal("lost recovered answer")
			}
			if outcome == "failed_offline" && (run.Error == nil || run.Error.Code != "authentication_failed") {
				t.Fatal("lost original failure", run.Error)
			}
			if outcome == "incomplete_exit" && (run.Error == nil || run.Error.Code != "harness_failed") {
				t.Fatal("unknown outcome treated as success", run.Error)
			}
			after, err := s.History(ctx, a.SessionID, &a.RunID, 10, "", nil)
			wantItems := 2
			if want == session.Completed {
				wantItems++
			}
			if err != nil || len(after.Items) != wantItems || !reflect.DeepEqual(before.Items, after.Items[:2]) ||
				!bytes.Equal(box.files[draft], body) || box.creates != 1 || box.resumes != 1 || box.starts != 1 || box.launches != 1 || box.steers != 0 {
				t.Fatal("work replayed or checkpoint lost", err)
			}
			saved, err := s.ServiceCredentials(ctx, a.SessionID, a.RunID)
			if err != nil || saved.Context.InvocationID != access.Context.InvocationID || saved.Entries["kord"].Grant != access.Entries["kord"].Grant {
				t.Fatal("grant changed on reconnect", err)
			}
		})
	}
}

func TestAgentBoxContinuityLongPauseBeforeCleanup(t *testing.T) {
	ctx := t.Context()
	s, box, a, e := setupHooks(t, true, false)
	tickUntil(t, e, func() bool { return box.starts == 1 })
	const draft = "/home/template/workspace/draft"
	if err := box.Write(ctx, draft, []byte("saved step")); err != nil {
		t.Fatal(err)
	}
	complete(box.remote)
	tickUntil(t, e, func() bool { return box.state == "paused" })
	now := time.Now().UTC()
	ageRetentionRun(t, s, a.RunID, now.Add(-15*24*time.Hour))
	if ids := retentionCandidates(t, s, now); len(ids) != 1 || ids[0] != a.SessionID {
		t.Fatal("expected expired paused sandbox")
	}
	// The user continues before the cleanup worker claims the old selection.
	request := admitRetentionRun(a.SessionID)
	next, err := s.Accept(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := e.cleanupRetainedSandbox(ctx, now.Add(sandboxCleanupInterval)); err != nil || result != "skipped" {
		t.Fatal(result, err)
	}
	tickUntil(t, e, func() bool { return box.starts == 2 })
	if box.deletes != 0 || box.creates != 1 || box.launches != 1 || box.resumes != 1 ||
		string(box.files[draft]) != "saved step" || len(box.invoked) != 4 {
		t.Fatal("lost the old workspace or replayed preparation")
	}
	complete(box.remote)
	tickUntil(t, e, func() bool { return box.state == "paused" })
	for _, id := range []session.Acceptance{a, next} {
		run, err := s.Run(ctx, id.SessionID, id.RunID)
		if err != nil || run.Status != session.Completed || run.FinalMessage == nil || run.FinalMessage.Text != "DONE" {
			t.Fatal("missing answer", run.Status, err)
		}
	}
}
