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

func TestCounselAuthorBinding(t *testing.T) {
	registered, err := os.ReadFile("counsel_reply_instance.txt")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/mattermost_reply.json")
	var tasks []Assignment
	if err != nil || json.Unmarshal(raw, &tasks) != nil || len(tasks) != 2 {
		t.Fatal("fixtures")
	}
	for _, a := range tasks {
		t.Run(a.MattermostReply.Mode, func(t *testing.T) {
			const ns = "mattermost:counsel"
			key := strings.Repeat("x", 40)
			a.Audience.Instance = strings.TrimSuffix(string(registered), "\n")
			a.Author.Namespace = ns
			a.Readers = []Principal{a.Author}
			now := time.Now().UTC()
			a.Confirmation.ObservedAt = now
			if a.Seal(key) != nil || a.Verify(key, now) != nil {
				t.Fatal("original namespace rejected")
			}
			raw, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Decode(raw)
			if err != nil || got.Author != a.Author || got.InvocationID != a.InvocationID || got.Readers[0] != a.Author {
				t.Fatal("identity changed")
			}
			if _, err = DecodeForAction(raw); err == nil {
				t.Fatal("accepted for action")
			}
			for _, bad := range []string{"mattermost:" + CounselWorkflow, "mattermost:company", ns + "-other", "mattermost/Counsel", "mattermost:Counsel", ns + " "} {
				b := a
				b.Author.Namespace = bad
				b.Readers = []Principal{b.Author}
				if b.Verify(key, now) == nil || b.Seal(key) == nil {
					t.Fatal("substituted namespace allowed")
				}
			}
			stranger := a
			stranger.Author.ID = strings.Repeat("z", 26)
			if stranger.Seal(key) == nil {
				t.Fatal("reader differs from author")
			}
			stranger.Readers = []Principal{stranger.Author}
			if stranger.Verify(key, now) == nil {
				t.Fatal("author substituted under original signature")
			}
			grouped := a
			grouped.Audience.Groups = []AudienceGroup{{Instance: a.Audience.Instance, TeamID: strings.Repeat("t", 26), Revision: "1"}}
			if grouped.Seal(key) == nil {
				t.Fatal("dynamic audience accepted for a protected reply")
			}
			for _, origin := range []string{"https://counsel.invalid", a.Audience.Instance + ".invalid", a.Audience.Instance + "/", strings.ToUpper(a.Audience.Instance)} {
				other := a
				other.Audience.Instance = origin
				if other.Seal(key) == nil {
					t.Fatal("legacy namespace on another instance")
				}
			}
		})
	}
}
