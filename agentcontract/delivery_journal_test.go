package agentcontract

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestDeliveryJournalDoesNotRetainPermissions(t *testing.T) {
	key := strings.Repeat("x", 40)
	now := time.Now().UTC()
	actor := Principal{Namespace: "mm", ID: "author", PrincipalID: "42"}
	ordinary := Assignment{Schema: Version, InvocationID: uuid.New(), Agent: "new-agent", Author: actor, Readers: []Principal{actor}, Text: "request",
		Delivery:     Route{Connector: "mattermost", Source: "source", Chat: "room", Thread: "root", Message: "post"},
		Audience:     Audience{Kind: "exact", Instance: "source", ChannelID: "room", ChannelType: "P", Complete: true},
		Confirmation: Confirmation{ObservedAt: now}}
	if err := ordinary.Seal(key); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ordinary)
	if err != nil || strings.Contains(string(raw), "delivery_journal") || strings.Contains(string(raw), "mattermost_team_id") || ordinary.UsesDeliveryJournal() {
		t.Fatal("legacy contract changed")
	}
	a := ordinary
	a.DeliveryJournal = true
	if a.Verify(key, now) == nil {
		t.Fatal("unsigned marker accepted")
	}
	for _, ch := range []string{"P", "D", "G", "O"} {
		task := a
		task.Audience.ChannelType = ch
		if ch == "O" {
			task.Audience.Kind = "team-current"
			task.Audience.Groups = []AudienceGroup{{Instance: "source", TeamID: "team", Revision: "1"}}
		}
		if err := task.Seal(key); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(task)
		if err != nil || !strings.Contains(string(encoded), `"delivery_journal":true`) {
			t.Fatal("missing signed field")
		}
		saved, err := Decode(encoded)
		if err != nil || !saved.UsesDeliveryJournal() || saved.RetainsPermissions() || saved.RetainedScheduleShape() || saved.ContinuousRun || saved.Verify(key, now) != nil || saved.VerifyActive(key, now.Add(21*time.Minute)) == nil {
			t.Fatal("journal changed authority", ch, err)
		}
		saved.DeliveryJournal = false
		if saved.Verify(key, now) == nil {
			t.Fatal("removed marker accepted")
		}
	}
	for name, change := range map[string]func(*Assignment){
		"group without marker": func(x *Assignment) { x.Audience.ChannelType = "G"; x.DeliveryJournal = false },
		"incomplete group":     func(x *Assignment) { x.Audience.ChannelType = "G"; x.Audience.Complete = false },
		"team group": func(x *Assignment) {
			x.Audience.ChannelType = "G"
			x.Audience.Kind = "team-current"
			x.Audience.Groups = []AudienceGroup{{TeamID: "other"}}
		},
		"missing group readers": func(x *Assignment) { x.Audience.ChannelType = "G"; x.Readers = nil },
		"telegram":              func(x *Assignment) { x.Delivery.Connector = "telegram"; x.Audience.ChannelType = "telegram-private" },
		"bot":                   func(x *Assignment) { x.Author.BotID = "bot"; x.Readers = []Principal{x.Author} },
		"report": func(x *Assignment) {
			x.ReportJob = &ReportJob{JobID: uuid.New(), BindingSHA256: strings.Repeat("a", 64), InputSHA256: strings.Repeat("b", 64)}
		},
		"parent": func(x *Assignment) {
			x.ProviderContext = map[string]json.RawMessage{"mcp_parent": json.RawMessage("null")}
		},
		"window":          func(x *Assignment) { x.RunWindowSeconds = 3600 },
		"private":         func(x *Assignment) { x.PrivateGroup = &PrivateGroup{} },
		"missing thread":  func(x *Assignment) { x.Delivery.Thread = "" },
		"schedule":        func(x *Assignment) { x.ScheduledText = &ScheduledText{} },
		"scheduled route": func(x *Assignment) { x.Delivery.Thread = "space-schedule:" + uuid.NewString() },
		"occurrence":      func(x *Assignment) { x.Delivery.Message = "space-occurrence:" + uuid.NewString() },
		"incomplete":      func(x *Assignment) { x.Audience.Complete = false },
	} {
		t.Run(name, func(t *testing.T) {
			x := a
			change(&x)
			if x.Seal(key) == nil || x.UsesDeliveryJournal() {
				t.Fatal("invalid marker")
			}
		})
	}
	team := a
	team.MattermostTeamID = strings.Repeat("a1", 13)
	if err := team.Seal(key); err != nil || team.RetainsPermissions() {
		t.Fatal("team ID", err)
	}
	encoded, err := json.Marshal(team)
	if err != nil || !strings.Contains(string(encoded), `"mattermost_team_id":"`+team.MattermostTeamID+`"`) {
		t.Fatal("missing team ID")
	}
	for _, id := range []string{"", strings.Repeat("b", 26)} {
		changed := team
		changed.MattermostTeamID = id
		if changed.Verify(key, now) == nil {
			t.Fatal("unsigned team change")
		}
	}
	for _, id := range []string{strings.Repeat("A", 26), strings.Repeat("a", 25), strings.Repeat("a", 27), strings.Repeat("a", 25) + "-"} {
		changed := team
		changed.MattermostTeamID = id
		if changed.Seal(key) == nil {
			t.Fatal("invalid team ID")
		}
	}
	for _, ch := range []string{"D", "G", "O"} {
		changed := team
		changed.Audience.ChannelType = ch
		if ch == "O" {
			changed.Audience.Kind = "team-current"
			changed.Audience.Groups = []AudienceGroup{{Instance: "source", TeamID: team.MattermostTeamID, Revision: "1"}}
		}
		if changed.Seal(key) == nil {
			t.Fatal("unexpected team binding", ch)
		}
	}
	for _, change := range []func(*Assignment){
		func(x *Assignment) { x.Delivery.Thread = "space-schedule:" + uuid.NewString() },
		func(x *Assignment) { x.ScheduledText = &ScheduledText{} },
		func(x *Assignment) { x.Delivery.Connector = "telegram"; x.Audience.ChannelType = "telegram-private" },
	} {
		changed := team
		change(&changed)
		if changed.Seal(key) == nil {
			t.Fatal("not an ordinary private channel")
		}
	}
	a.Agent = "mark"
	a.ContinuousRun = true
	if a.Seal(key) == nil {
		t.Fatal("mixed modes")
	}
	a.DeliveryJournal = false
	a.MattermostTeamID = strings.Repeat("a", 26)
	if err := a.Seal(key); err != nil || !a.RetainsPermissions() || a.Verify(key, now) != nil {
		t.Fatal("continuous private channel lost its signed team", err)
	}
	a.MattermostTeamID = ""
	if a.Verify(key, now) == nil {
		t.Fatal("removed team accepted")
	}
	a.Audience.ChannelType = "G"
	if err := a.Seal(key); err != nil || !a.UsesDeliveryJournal() || !a.RetainsPermissions() {
		t.Fatal("continuous group changed", err)
	}
}
