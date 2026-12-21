package agentcontract

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestContinuousRunOnlyForOrdinarySignedAssignments(t *testing.T) {
	now := time.Now().UTC()
	key := strings.Repeat("c", 40)
	human := Principal{Namespace: "test", ID: "1", PrincipalID: "5"}
	for _, agent := range []string{"mark", "counsel", "devkord", "finance", "cxassist", "counsel-beta", "legalbor", "crm"} {
		for _, route := range []string{"telegram", "mattermost"} {
			t.Run(agent+"/"+route, func(t *testing.T) {
				a := Assignment{Schema: Version, InvocationID: uuid.New(), ContinuousRun: true,
					Agent: agent, Author: human, Readers: []Principal{human}, Text: "ordinary assignment",
					Delivery:     Route{Connector: route, Source: "test", Chat: "-7", Thread: uuid.NewString(), Message: "1"},
					Audience:     Audience{Kind: "exact", Instance: "https://test.invalid", ChannelID: "-7", ChannelType: "telegram-managed", Complete: true},
					Confirmation: Confirmation{ObservedAt: now, Epoch: 1, Revision: "v1"}}
				if route == "mattermost" {
					a.Audience.ChannelType = "P"
					a.Audience.ChannelID = strings.Repeat("x", 26)
					a.Delivery.Chat = a.Audience.ChannelID
				}
				want := agent == "mark" || agent == "counsel" || agent == "devkord" || route == "mattermost" && (agent == "finance" || agent == "cxassist")
				if err := a.Seal(key); (err == nil) != want || a.RetainsPermissions() != want {
					t.Fatal("wrong eligibility", err)
				}
				if !want {
					return
				}
				group := a
				group.Audience.ChannelType = "G"
				if err := group.Seal(key); (err == nil) != (route == "mattermost") {
					t.Fatal("wrong group eligibility", err)
				}
				if route == "mattermost" {
					for _, mutate := range []func(*Assignment){
						func(task *Assignment) { task.ContinuousRun = false },
						func(task *Assignment) { task.Audience.Complete = false },
						func(task *Assignment) { task.Audience.Kind = "team-current" },
						func(task *Assignment) { task.Audience.Groups = []AudienceGroup{{TeamID: "other"}} },
					} {
						changed := group
						mutate(&changed)
						if changed.Seal(key) == nil {
							t.Fatal("group accepted without an exact, complete signed assignment")
						}
					}
				}
				if a.Verify(key, now) != nil || a.Verify(key, now.Add(24*time.Hour)) == nil || a.VerifyActive(key, now.Add(24*time.Hour)) != nil {
					t.Fatal("new admission and persisted renewal must use distinct freshness rules")
				}
				for _, mutate := range []func(*Assignment){
					func(task *Assignment) { task.Author.ID = "someone-else" },
					func(task *Assignment) { task.Text += " changed" },
					func(task *Assignment) { task.Audience.Complete = false },
					func(task *Assignment) { task.ContinuousRun = false },
					func(task *Assignment) { task.RunWindowSeconds = 7200 },
					func(task *Assignment) { task.ReportJob = &ReportJob{} },
					func(task *Assignment) { task.PrivateGroup = &PrivateGroup{} },
				} {
					changed := a
					mutate(&changed)
					if changed.VerifyActive(key, now) == nil {
						t.Fatal("altered assignment verified")
					}
				}
			})
		}
	}
}
