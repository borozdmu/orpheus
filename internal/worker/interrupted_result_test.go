//go:build integration

package worker

import (
	"testing"

	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestModelContinuationInterruptedResult(t *testing.T) {
	for _, tc := range []struct {
		name string
		want session.Status
	}{
		{"saved", session.Completed},
		{"cancel", session.Cancelled},
		{"unknown_action", session.Failed},
		{"authentication", session.Failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r, a, e, _ := modelTask(t, "devkord", "mattermost")
			tick(t, e)
			cause := interruptedStream
			if tc.name == "cancel" {
				if _, err := s.Cancel(t.Context(), a.SessionID, a.RunID); err != nil {
					t.Fatal(err)
				}
			} else {
				if tc.name == "authentication" {
					cause = `{"message":"401 unauthorized"}`
				}
				if tc.name == "unknown_action" {
					r.turns[0].Items = append(r.turns[0].Items, harness.Item{Type: "tool", NativeID: "tool", Index: 1, Name: "commandExecution", Status: "unknown", Completeness: "unknown"})
				}
				r.turns[0].Items = append(r.turns[0].Items, harness.Item{Type: "assistant", NativeID: "complete", Index: len(r.turns[0].Items), Kind: new("answer"), Text: "saved"})
				tick(t, e)
				r.turns[0].Items = r.turns[0].Items[:1]
			}
			stopModel(r, cause, "")
			tick(t, e)
			v, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || v.Status != tc.want || r.starts != 1 {
				t.Fatal(err, v.Status, r.starts)
			}
			if tc.want == session.Completed && (v.FinalMessage == nil || v.FinalMessage.Text != "saved" || v.Error != nil) {
				t.Fatal("missing or failed answer")
			}
		})
	}
}
