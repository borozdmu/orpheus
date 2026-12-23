package agentcontract

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSecretaryPrivateDialog(t *testing.T) {
	workspace, dialog := "abcdeabcdeabcdeabcdeabcdeabcdefa", uuid.NewString()
	person := Principal{Namespace: "secretary:" + workspace, ID: "12", PrincipalID: "34"}
	task := Assignment{
		Schema: Version, InvocationID: uuid.New(), Agent: "devkord", Author: person,
		Readers: []Principal{person}, Text: "hello",
		Delivery:     Route{Connector: "secretary", Source: workspace, Chat: dialog, Message: uuid.NewString()},
		Audience:     Audience{Kind: "exact", ChannelType: "secretary-private", Complete: true, Instance: person.Namespace, ChannelID: dialog},
		Confirmation: Confirmation{ObservedAt: time.Now()},
	}
	q, _ := json.Marshal(task.Delivery.Message)
	task.ProviderContext = map[string]json.RawMessage{"agent_id": json.RawMessage(`"devkord"`), "secretary_question": q}
	if task.RetainsPermissions() {
		t.Fatal("secretary may not retain permissions")
	}
	if err := task.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Assignment){
		"continuous":       func(a *Assignment) { a.ContinuousRun = true },
		"extended window":  func(a *Assignment) { a.RunWindowSeconds = 7200 },
		"group":            func(a *Assignment) { a.Audience.ChannelType = "G" },
		"private group":    func(a *Assignment) { a.PrivateGroup = new(PrivateGroup) },
		"report":           func(a *Assignment) { a.ReportJob = new(ReportJob) },
		"wrong agent":      func(a *Assignment) { a.Agent = "mark" },
		"changed question": func(a *Assignment) { a.Delivery.Message = uuid.NewString() },
		"changed chat":     func(a *Assignment) { a.Delivery.Chat = uuid.NewString() },
		"invalid id":       func(a *Assignment) { a.Author.ID = "0"; a.Readers = []Principal{a.Author} },
		"changed author":   func(a *Assignment) { a.Author.ID = "22" },
		"wrong workspace":  func(a *Assignment) { a.Delivery.Source = uuid.NewString() },
		"wrong transport":  func(a *Assignment) { a.Delivery.Connector = "telegram" },
		"wrong audience":   func(a *Assignment) { a.Audience.ChannelType = "D" },
		"extra reader": func(a *Assignment) {
			a.Readers = append(a.Readers, Principal{Namespace: person.Namespace, ID: "13", PrincipalID: "35"})
		},
		"attachment":   func(a *Assignment) { a.Attachments = []Attachment{{ID: "file"}} },
		"group thread": func(a *Assignment) { a.Delivery.Thread = "group" },
		"incomplete":   func(a *Assignment) { a.Audience.Complete = false },
	} {
		t.Run(name, func(t *testing.T) {
			changed := task
			change(&changed)
			if changed.Validate() == nil {
				t.Fatal("accepted invalid private dialog")
			}
		})
	}
}
