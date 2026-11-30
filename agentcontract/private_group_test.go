package agentcontract

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPrivateGroupRequiresItsOwnWitness(t *testing.T) {
	key := strings.Repeat("x", 32)
	owner := Principal{ID: "10", PrincipalID: "21", Namespace: "telegram:dm"}
	member := owner
	member.Namespace = "telegram:team"
	private := Audience{Kind: "exact", Instance: "telegram", ChannelType: "telegram-private", ChannelID: "10", Complete: true}
	group := Audience{Kind: "exact", Instance: "telegram", ChannelType: "telegram-managed", ChannelID: "-70", Complete: true}
	task := Assignment{Schema: Version, Agent: "mark", InvocationID: uuid.New(), Author: owner, Readers: []Principal{owner}, Audience: private,
		PrivateGroup: &PrivateGroup{Author: member, Audience: group, Readers: []Principal{member}, UpdateID: 88},
		Delivery:     Route{Connector: "telegram", Source: "bot", Chat: "10", Thread: uuid.NewString(), Message: "100"}, Text: "find registration", Confirmation: Confirmation{ObservedAt: time.Now().UTC()}}
	if err := task.Seal(key); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(task)
	for _, tc := range []struct {
		header   string
		attached bool
		want     int
	}{{"", true, 403}, {"private-group.v1", false, 403}, {"private-group.v1", true, 200}} {
		forbidden := func(context.Context, Assignment) error { t.Fatal("ordinary confirmation called"); return nil }
		var checked func(context.Context, Assignment) error
		if tc.attached {
			checked = func(context.Context, Assignment) error { return nil }
		}
		h := ConnectorHandler(func() string { return key }, forbidden, nil, checked)
		r := httptest.NewRequest(http.MethodPost, "/confirm", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("X-Orpheus-Witness", tc.header)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.want {
			t.Fatalf("witness %q got %d", tc.header, rec.Code)
		}
	}
	for _, mutate := range []func(*Assignment){func(a *Assignment) { a.Delivery.Chat = "11" }, func(a *Assignment) { a.PrivateGroup.Author.PrincipalID = "22" }, func(a *Assignment) { a.PrivateGroup.Readers = nil }, func(a *Assignment) { a.PrivateGroup.Audience.Instance = "other" }, func(a *Assignment) { a.PrivateGroup.UpdateID = 0 }, func(a *Assignment) {
		a.ProviderContext = map[string]json.RawMessage{"mcp_parent": json.RawMessage("null")}
	}} {
		var bad Assignment
		if err := json.Unmarshal(raw, &bad); err != nil {
			t.Fatal(err)
		}
		mutate(&bad)
		if bad.Validate() == nil {
			t.Error("accepted a different private owner, group or origin")
		}
	}
}
