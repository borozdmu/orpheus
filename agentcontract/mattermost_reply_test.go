package agentcontract

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCounselMattermostReply(t *testing.T) {
	raw, err := os.ReadFile("testdata/mattermost_reply.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []json.RawMessage
	if json.Unmarshal(raw, &fixtures) != nil || len(fixtures) != 2 {
		t.Fatal("fixtures")
	}
	for i, name := range []string{"public_text", "author_dm"} {
		t.Run(name, func(t *testing.T) {
			a, err := Decode(fixtures[i])
			if err != nil {
				t.Fatalf("signed route shape unavailable: %v", err)
			}
			now := time.Now().UTC()
			a.Confirmation.ObservedAt = now
			key := strings.Repeat("x", 40)
			if a.Seal(key) != nil || a.Verify(key, now) != nil || !a.UsesDeliveryJournal() || a.RetainsPermissions() {
				t.Fatal("wrong authority")
			}
			if i == 0 && a.Audience.Validate() == nil {
				t.Fatal("incomplete audience used as ordinary")
			}
			b, _ := json.Marshal(a)
			moved := a
			moved.Delivery.Chat = strings.Repeat("r", 26)
			moved.Audience.ChannelID = moved.Delivery.Chat
			if moved.Verify(key, now) == nil || i == 0 && moved.Seal(key) == nil {
				t.Fatal("changed recipient")
			}
			for _, pair := range [][2]string{{name, "invalid"}, {"90001", "90002"}, {"v1:", "v2:"}, {"fictional-space", "other-space"}, {"origin_message", "ignored_message"}} {
				var changed Assignment
				if json.Unmarshal([]byte(strings.Replace(string(b), pair[0], pair[1], 1)), &changed) == nil && changed.Verify(key, now) == nil {
					t.Errorf("accepted changed %s", pair[0])
				}
			}
			for _, change := range []func(*Assignment){
				func(x *Assignment) {
					x.Readers = append(x.Readers, Principal{Namespace: "other", ID: "other", PrincipalID: "other"})
				},
				func(x *Assignment) { x.Delivery.Thread = "other" },
				func(x *Assignment) { x.Agent = "finance" }, func(x *Assignment) { x.Audience.Complete = !x.Audience.Complete },
				func(x *Assignment) { x.DeliveryJournal = false; x.ContinuousRun = true },
				func(x *Assignment) { x.Attachments = []Attachment{{ID: "file"}} },
				func(x *Assignment) { x.PrivateGroup = &PrivateGroup{} },
			} {
				x := a
				change(&x)
				if x.Seal(key) == nil {
					t.Error("wrong shape")
				}
			}
		})
	}
}

func TestActionAssignmentScope(t *testing.T) {
	raw, err := os.ReadFile("testdata/mattermost_reply.json")
	var tasks []json.RawMessage
	if err != nil || json.Unmarshal(raw, &tasks) != nil || len(tasks) != 2 {
		t.Fatal("reply fixtures")
	}
	for _, task := range tasks {
		a, err := Decode(task)
		if err != nil || a.MattermostReply == nil {
			t.Fatal("invalid reply fixture")
		}
		if _, err := DecodeForAction(task); err == nil {
			t.Error("reply accepted for an action", a.MattermostReply.Mode)
		}
		// The same confirmed DM as an ordinary assignment is still eligible
		// for the caller's independent grant and operation checks.
		if a.MattermostReply.Mode == "author_dm" {
			a.MattermostReply = nil
			a.Delivery.Thread = a.Delivery.Message
			ordinary, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := DecodeForAction(ordinary); err != nil || got.InvocationID != a.InvocationID {
				t.Fatal("ordinary assignment changed", err)
			}
		}
	}
}
