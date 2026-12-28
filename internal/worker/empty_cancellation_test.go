//go:build integration

package worker

import (
	"fmt"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestCancelledEmptyContinuation(t *testing.T) {
	for _, mode := range []string{
		"empty", "spaces", "file", "missing", "null", "malformed", "not_ready", "errors",
		"wrong_run", "wrong_session", "tool", "unknown", "saved", "no_cancel",
	} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			s, box, a, e := setupHooks(t, true, false)
			grantModelTask(t, s, box.remote, a, "mark", "mattermost")
			tickUntil(t, e, func() bool { return box.starts == 1 })
			commands := box.credentialCommands
			probes := 0
			box.credentialCommands = func(cmd string) ([]byte, error) {
				if strings.HasPrefix(cmd, "python3 -I -S -c ") {
					probes++
					return []byte("empty"), nil
				}
				return commands(cmd)
			}
			stopModel(box.remote, "", "")
			tick(t, e)
			if box.starts != 2 || probes != 1 {
				t.Fatal("expected one continuation")
			}
			turn := &box.turns[1]
			switch mode {
			case "tool":
				turn.Items = append(turn.Items, harness.Item{Type: "tool", NativeID: "tool", Index: 1, Name: "commandExecution", Status: "completed", Completeness: "complete"})
			case "unknown":
				turn.UncertainHistory = true
			case "saved":
				turn.Items = append(turn.Items, harness.Item{Type: "assistant", NativeID: "answer", Index: 1, Kind: new("answer"), Text: "saved"})
			}
			tick(t, e)
			turn.Items, turn.UncertainHistory = turn.Items[:1], false
			if mode != "no_cancel" {
				if got, err := s.Cancel(ctx, a.SessionID, a.RunID); err != nil || got.Status != session.Cancelling {
					t.Fatal("cancellation was not accepted")
				}
			}
			box.autoResult = false
			text := ""
			if mode == "spaces" {
				text = "   "
			}
			stopModel(box.remote, "", text)
			tick(t, e)
			run, err := s.Run(ctx, a.SessionID, a.RunID)
			if err != nil || run.Status != session.Finalizing || len(box.hookEnv) != 3 || box.hookEnv[2]["ORPHEUS_AGENT_STATUS"] != "completed" {
				t.Fatal("finalized before the file inventory")
			}
			e.Disconnect()
			e = executor(a.SessionID, s, box.remote)
			e.Platform = box
			t.Cleanup(e.Disconnect)
			sid, rid := a.SessionID, a.RunID
			files := `,"files":[]`
			stage := "ready"
			switch mode {
			case "file":
				files = `,"files":[{}]`
			case "missing":
				files = ""
			case "null":
				files = `,"files":null`
			case "malformed":
				files = `,"files":[`
			case "not_ready":
				stage = "pending"
			case "errors":
				files = `,"files":[],"errors":["incomplete"]`
			case "wrong_run":
				rid = a.SessionID
			case "wrong_session":
				sid = a.RunID
			}
			output := fmt.Sprintf(`{"schema":1,"stage":%q,"session_id":%q,"run_id":%q%s}`, stage, sid, rid, files)
			box.completeHook(box.hookEnv[2]["ORPHEUS_HOOK_OPERATION_ID"], output)
			tick(t, e)
			run, err = s.Run(ctx, a.SessionID, a.RunID)
			want := session.Completed
			if mode == "empty" || mode == "spaces" {
				want = session.Cancelled
			}
			if err != nil || run.Status != want || run.AgentStatus == nil || *run.AgentStatus != want ||
				len(run.Hooks) != 3 || run.Hooks[2].Status != "completed" || box.starts != 2 || box.launches != 1 || len(box.invoked) != 3 {
				t.Fatalf("status=%s want=%s starts=%d launches=%d hooks=%d", run.Status, want, box.starts, box.launches, len(box.invoked))
			}
			if mode != "no_cancel" && (probes != 1 || run.CancelRequestedAt == nil || run.StopReason == nil || *run.StopReason != "user_request") {
				t.Fatal("cancellation lost or outbox probed again")
			}
			if mode == "saved" && (run.FinalMessage == nil || run.FinalMessage.Text != "saved") {
				t.Fatal("saved answer lost")
			}
		})
	}
}
