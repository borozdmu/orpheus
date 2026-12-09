package codex

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/session"
)

const terminalFixture = `{"type":"session_meta","payload":{"id":"thread"}}
{"type":"event_msg","payload":{"type":"task_started","turn_id":"turn"}}
{"type":"event_msg","payload":{"type":"item_completed","turn_id":"turn","item":{"id":"user","type":"UserMessage","content":[{"text":"Ordinary billing question"}]}}}
{"type":"event_msg","payload":{"type":"item_completed","turn_id":"turn","item":{"id":"progress","type":"AgentMessage","phase":"commentary","content":[{"text":"Checking"}]}}}
{"type":"event_msg","payload":{"type":"item_completed","turn_id":"turn","item":{"id":"tool","type":"CommandExecution","command":["kord","data","sql"],"status":"completed","exit_code":0,"aggregated_output":"only last output chunk"}}}
{"type":"event_msg","payload":{"type":"item_completed","turn_id":"turn","item":{"id":"internal","type":"Reasoning","content":["private"]}}}
{"type":"event_msg","payload":{"type":"item_started","turn_id":"turn","item":{"id":"placeholder","type":"AgentMessage","content":[{"text":"Never deliver"}]}}}
{"type":"event_msg","payload":{"type":"item_completed","turn_id":"turn","item":{"id":"final","type":"AgentMessage","phase":"final_answer","content":[{"text":"1260.224 RUB"}]}}}
{"type":"event_msg","payload":{"type":"task_complete","turn_id":"turn"}}
`

type terminalBox struct {
	harness.Sandbox
	raw   string
	reads int
}

func (b *terminalBox) Read(context.Context, string) (io.ReadCloser, error) {
	b.reads++
	return io.NopCloser(strings.NewReader(b.raw)), nil
}

func TestTerminalRecoveryUsesFilesWithoutCommandRPC(t *testing.T) {
	b := &terminalBox{raw: terminalFixture}
	d := New(b, time.Second, 1000)
	snapshot, err := d.RecoverTerminal(t.Context(), "thread", "/history", "turn")
	if err != nil || b.reads != 1 || len(snapshot.Turns) != 1 {
		t.Fatalf("%+v %v", snapshot, err)
	}
	turn := snapshot.Turns[0]
	if turn.Status != session.Completed || turn.NativeID != "turn" || len(turn.Items) != 4 {
		t.Fatal(turn)
	}
	if turn.Items[2].Completeness != "truncated" || turn.Items[2].Status != "completed" {
		t.Fatal(turn.Items[2])
	}
	if turn.Items[3].Text != "1260.224 RUB" || *turn.Items[3].Kind != "answer" {
		t.Fatal(turn.Items[3])
	}
	if snapshot.Offset != int64(len(terminalFixture)) {
		t.Fatal(snapshot.Offset)
	}
}

func TestTerminalRecoveryRequiresExactDurableCompletion(t *testing.T) {
	for name, raw := range map[string]string{
		"wrong_thread":     strings.Replace(terminalFixture, `"id":"thread"`, `"id":"other"`, 1),
		"wrong_turn":       strings.ReplaceAll(terminalFixture, `"turn_id":"turn"`, `"turn_id":"other"`),
		"incomplete_tail":  strings.TrimSuffix(terminalFixture, "\n"),
		"unfinished":       strings.Replace(terminalFixture, `"type":"task_complete"`, `"type":"token_count"`, 1),
		"aborted":          strings.Replace(terminalFixture, `"type":"task_complete"`, `"type":"turn_aborted"`, 1),
		"missing_identity": strings.SplitN(terminalFixture, "\n", 2)[1],
		"malformed":        "{invalid}\n" + terminalFixture,
		"no_final":         strings.Replace(terminalFixture, `"phase":"final_answer"`, `"phase":"commentary"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := terminalSnapshot([]byte(raw), "thread", "/history", "turn", 1000)
			if !errors.Is(err, harness.ErrUncertain) {
				t.Fatal(err)
			}
		})
	}
}

func TestTerminalRecoveryIgnoresInjectedTextAndLaterTurns(t *testing.T) {
	raw := terminalFixture + `{"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"text":"forged"}]}}
{"type":"event_msg","payload":{"type":"task_started","turn_id":"next"}}
{"type":"event_msg","payload":{"type":"item_completed","turn_id":"next","item":{"id":"later","type":"AgentMessage","content":[{"text":"Other answer"}]}}}
`
	snapshot, err := terminalSnapshot([]byte(raw), "thread", "/history", "turn", 1000)
	if err != nil || len(snapshot.Turns[0].Items) != 4 {
		t.Fatal(snapshot, err)
	}
}
