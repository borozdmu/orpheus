//go:build integration

package worker

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/harness/codex"
	"github.com/orpheus-agents/orpheus/internal/session"
)

type cancelAfterObservation struct {
	harness.Driver
	cancel func()
}

func (d *cancelAfterObservation) Committed() {
	d.Driver.Committed()
	d.cancel()
}

func TestModelContinuationCancelBeforeStart(t *testing.T) {
	s, r, a, e, _ := modelTask(t, "finance", "mattermost")
	ctx := t.Context()
	tick(t, e)
	stopModel(r, interruptedStream, "partial")
	var id uuid.UUID
	e.driver = &cancelAfterObservation{e.driver, func() {
		op, err := s.LatestAttempt(ctx, a.SessionID, "start")
		if err != nil || op == nil || op.MessageID != nil || op.Status != "sending" || r.starts != 1 {
			t.Fatal("missed dispatch boundary")
		}
		id = op.ID
		if _, err := s.Cancel(ctx, a.SessionID, a.RunID); err != nil {
			t.Fatal(err)
		}
	}}
	tick(t, e)
	v, err := s.Run(ctx, a.SessionID, a.RunID)
	if err != nil || v.Status != session.Cancelled || r.starts != 1 || r.cancels != 0 {
		t.Fatal("cancel lost", v.Status, r.starts, r.cancels, err)
	}
	op, err := s.GetOperation(ctx, id)
	if err != nil || op == nil || op.Status != "failed" {
		t.Fatal("unsent operation left uncertain", err)
	}
}

func TestModelContinuationFirstReceipt(t *testing.T) {
	for _, mode := range []string{"empty", "stream", "ambiguous", "missing", "tool"} {
		t.Run(mode, func(t *testing.T) {
			s, r, a, e, _ := modelTask(t, "counsel", "telegram")
			ctx := t.Context()
			r.lostStart = true
			if err := e.Tick(ctx); err != nil && !errors.Is(err, harness.ErrUncertain) {
				t.Fatal(err)
			}
			before, err := s.ServiceCredentials(ctx, a.SessionID, a.RunID)
			if err != nil {
				t.Fatal(err)
			}
			e.Disconnect()
			if mode == "stream" {
				stopModel(r, interruptedStream, "draft")
			} else {
				stopModel(r, "", "")
			}
			switch mode {
			case "ambiguous":
				duplicate := r.turns[0]
				duplicate.NativeID = "another"
				r.turns = append(r.turns, duplicate)
			case "missing":
				r.turns[0].Items[0].Text = "other"
			case "tool":
				r.turns[0].Items = append(r.turns[0].Items, harness.Item{Type: "tool", Name: "fileChange", NativeID: "output", Index: 1, Status: "unknown", Input: json.RawMessage("{}"), Completeness: "unknown"})
			}
			e = executor(a.SessionID, s, r)
			t.Cleanup(e.Disconnect)
			tick(t, e)
			if mode == "stream" || mode == "empty" {
				if r.starts != 2 || r.opens != 1 || len(r.turns) != 2 || !strings.Contains(r.turns[1].Items[0].Text, "Служебный номер продолжения") {
					t.Fatal("expected one continuation in the original thread", r.starts)
				}
				complete(r)
				tick(t, e)
				v, err := s.Run(ctx, a.SessionID, a.RunID)
				if err != nil || v.Status != session.Completed || v.FinalMessage == nil || v.FinalMessage.Text != "DONE" || r.starts != 2 {
					t.Fatal("lost recovered response", err)
				}
			} else if r.starts != 1 {
				t.Fatal("unconfirmed or unsafe attempt repeated", r.starts)
			}
			after, err := s.ServiceCredentials(ctx, a.SessionID, a.RunID)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("changed assignment, readers or grants", err)
			}
		})
	}
}

func TestModelContinuationCompletedItem(t *testing.T) {
	for _, mode := range []string{"confirmed", "lost-completion", "blank", "different-blank", "first-observation"} {
		t.Run(mode, func(t *testing.T) {
			s, r, a, e, _ := modelTask(t, "finance", "mattermost")
			tick(t, e)
			native := codex.NativeTurn{ID: "turn-1", Status: "inProgress", Items: []codex.NativeItem{
				{ID: "user", Type: "userMessage"}, {ID: "final", Type: "agentMessage", Phase: "final_answer", Text: "READY"}}}
			observe := func(confirmed bool) {
				turn := codex.Normalize(codex.Thread{ID: "thread", Turns: []codex.NativeTurn{native}}, map[string]bool{"final": confirmed}, nil, 1024, nil, nil).Turns[0]
				turn.Items[0] = r.turns[0].Items[0]
				r.turns[0] = turn
				tick(t, e)
			}
			if mode != "first-observation" {
				observe(true)
			}
			native.Status = "failed"
			native.Error = json.RawMessage(interruptedStream)
			if mode == "blank" || mode == "different-blank" {
				native.Status = "completed"
				native.Error = nil
				native.Items[1].Text = " "
				if mode == "different-blank" {
					native.Items[1].ID = "empty"
				}
			}
			observe(mode == "confirmed" || mode == "first-observation")
			v, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || r.starts != 1 || v.FinalMessage == nil || v.FinalMessage.Text != "READY" {
				t.Fatal("saved answer demoted or lost", err, r.starts)
			}
		})
	}
}

func TestModelContinuationOutbox(t *testing.T) {
	for _, tc := range []struct{ connector, mode string }{
		{"mattermost", "ready"}, {"telegram", "ready"}, {"mattermost", "empty"}, {"telegram", "empty"}, {"mattermost", "unavailable"}, {"telegram", "symlink"},
	} {
		t.Run(tc.connector+"/"+tc.mode, func(t *testing.T) {
			s, box, a, e := setupHooks(t, true, false)
			grantModelTask(t, s, box.remote, a, "devkord", tc.connector)
			tickUntil(t, e, func() bool { return box.starts == 1 })
			root := t.TempDir()
			parent := filepath.Join(root, ".orpheus", tc.connector, "output")
			out := filepath.Join(parent, a.RunID.String(), "outbox")
			other := filepath.Join(parent, "other", "outbox")
			if err := os.MkdirAll(other, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(other, "earlier"), []byte("previous"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(out), 0700); err != nil {
				t.Fatal(err)
			}
			if tc.mode == "symlink" {
				if err := os.Symlink(t.TempDir(), out); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Mkdir(out, 0700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(out, "ready.csv")
			if tc.mode == "ready" {
				if err := os.WriteFile(file, []byte("READY"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			old := box.credentialCommands
			checked := 0
			box.credentialCommands = func(cmd string) ([]byte, error) {
				if !strings.HasPrefix(cmd, "python3 -I -S -c ") {
					return old(cmd)
				}
				checked++
				if tc.mode == "unavailable" {
					return nil, errors.New("sandbox unavailable")
				}
				// Run the real check against a throwaway workspace.
				cmd = strings.Replace(cmd, harness.Quote("/home/template/workspace"), harness.Quote(root), 1)
				return exec.CommandContext(t.Context(), "sh", "-c", cmd).Output()
			}
			stopModel(box.remote, "", "")
			tick(t, e)
			if checked != 1 {
				t.Fatal("outbox not checked exactly once", checked)
			}
			if tc.mode == "empty" {
				if box.starts != 2 {
					t.Fatal("an earlier run blocked recovery")
				}
				complete(box.remote)
			} else if box.starts != 1 {
				t.Fatal("repeated despite file or uncertainty")
			}
			tickUntil(t, e, func() bool {
				v, err := s.Run(t.Context(), a.SessionID, a.RunID)
				return err == nil && v.Status.Terminal()
			})
			if len(box.invoked) != 3 || box.hookEnv[2]["ORPHEUS_AGENT_STATUS"] != "completed" {
				t.Fatal("missing or repeated after_run")
			}
			if tc.mode == "ready" {
				raw, err := os.ReadFile(file)
				if err != nil || string(raw) != "READY" {
					t.Fatal("file changed", err)
				}
			}
		})
	}
}
