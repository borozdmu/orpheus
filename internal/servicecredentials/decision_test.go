package servicecredentials

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestCodexOperationBoundToGrantAndConnector(t *testing.T) {
	key := strings.Repeat("s", 40)
	reader := agentcontract.Principal{Namespace: "mm:test", ID: "owner", PrincipalID: "1"}
	a := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: "mark",
		Author: reader, Readers: []agentcontract.Principal{reader}, Text: "original assignment",
		ProviderContext: map[string]json.RawMessage{"agent_id": json.RawMessage(`"mark"`)},
		Audience:        agentcontract.Audience{Kind: "exact", Instance: "mm-test", ChannelID: "c", ChannelType: "P", Complete: true},
		Delivery:        agentcontract.Route{Connector: "mattermost", Source: "source", Chat: "c", Message: "m"},
		Confirmation:    agentcontract.Confirmation{ObservedAt: time.Now().UTC(), Revision: "role-1"}}
	if err := a.Seal(key); err != nil {
		t.Fatal(err)
	}
	stored, _ := json.Marshal(a)
	msg := json.RawMessage(stored)
	access := session.AccessContext{Assignment: &msg, InvocationID: a.InvocationID, Subject: session.AccessSubject{Namespace: reader.Namespace, ID: reader.ID}}
	op := strings.Repeat("a", 64)
	expected := map[string]string{"kind": "codex_operation", "method": "file", "action": "отчёт.txt", "operation_sha256": op, "author_namespace": reader.Namespace, "author_id": reader.ID}
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var b struct {
			Request    uuid.UUID         `json:"request_id"`
			Credential string            `json:"credential_id"`
			Operation  string            `json:"operation"`
			Check      map[string]string `json:"check"`
		}
		if err := json.NewDecoder(req.Body).Decode(&b); err != nil || b.Operation != "check_assignment" || b.Credential != "credential" || b.Check["kind"] != "codex_operation" {
			t.Error("wrong request")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"request_id": b.Request, "invocation_id": a.InvocationID, "assignment_digest": a.Confirmation.Digest,
			"check_sha256": checkDigest(expected), "allowed": true, "description": "Изменить тестовый документ"})
	}))
	defer provider.Close()
	cfg := Config{Protocol: agentcontract.Version, Endpoint: provider.URL, SecretEnv: "ISSUER", AudienceConnectors: map[string]AudienceConnector{"mattermost/source": {Endpoint: provider.URL + "/audience", SecretEnv: "OWNER"}}, TokenFile: "~/.kord/run.token"}
	entry := Entry{Config: cfg, Grant: Grant{CredentialID: "credential"}}
	client := Client{HTTP: provider.Client(), LookupSecret: func(n string) string {
		if n == "OWNER" {
			return key
		}
		return strings.Repeat("p", 40)
	}}

	entry.Grant.ExpiresAt = time.Now().Add(time.Hour)
	entry.Grant.RunExpiresAt = entry.Grant.ExpiresAt
	state := State{Context: access, Entries: map[string]Entry{"kord": entry}}
	valid := agentcontract.DecisionRequest{RequestID: uuid.New(), InvocationID: a.InvocationID, AssignmentDigest: a.Confirmation.Digest, Route: a.Delivery, Actor: a.Author}
	if valid.Sign(key) != nil || !client.VerifyDecision(entry, access, valid) {
		t.Fatal("valid list refused")
	}
	valid.QuestionID = uuid.New()
	valid.Decision = "accept"
	if client.VerifyDecision(entry, access, valid) {
		t.Fatal("list authorized reply")
	}
	if valid.Sign(key) != nil || !client.VerifyDecision(entry, access, valid) {
		t.Fatal("valid reply refused")
	}
	for _, edit := range []func(*agentcontract.DecisionRequest){
		func(r *agentcontract.DecisionRequest) { r.Route.Thread = "other" },
		func(r *agentcontract.DecisionRequest) { r.Actor.ID = "other" },
		func(r *agentcontract.DecisionRequest) { r.Actor.PrincipalID = "2" },
		func(r *agentcontract.DecisionRequest) { r.AssignmentDigest = strings.Repeat("b", 64) },
		func(r *agentcontract.DecisionRequest) { r.InvocationID = uuid.New() },
	} {
		changed := valid
		edit(&changed)
		if changed.Sign(key) != nil || client.VerifyDecision(entry, access, changed) {
			t.Fatal("wrong assignment authorized")
		}
	}
	for _, edit := range []func(*agentcontract.DecisionRequest){
		func(r *agentcontract.DecisionRequest) { r.QuestionID = uuid.New() },
		func(r *agentcontract.DecisionRequest) { r.Decision = "decline" },
		func(r *agentcontract.DecisionRequest) { r.RequestID = uuid.New() },
	} {
		changed := valid
		edit(&changed)
		if client.VerifyDecision(entry, access, changed) {
			t.Fatal("modified decision authorized")
		}
	}
	call := func(method, digest, action string) bool {
		return client.CheckCodexOperation(context.Background(), state, method, digest, action) == "Изменить тестовый документ"
	}
	if !call("file", op, expected["action"]) {
		t.Fatal("specific decision refused")
	}
	if call("file", op, "other") || call("file", strings.Repeat("b", 64), expected["action"]) || call("command", op, expected["action"]) {
		t.Fatal("decision reused for different operation")
	}
}
