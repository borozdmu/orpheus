package servicecredentials

import (
	"encoding/json"
	"maps"

	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestSecretaryRegisteredPrivateRun(t *testing.T) {
	key := strings.Repeat("k", 32)
	t.Setenv("TEST_CORPORATE_KEY", key)
	source, chat, question := strings.Repeat("e", 32), uuid.NewString(), uuid.NewString()
	reader := agentcontract.Principal{Namespace: "secretary:" + source, ID: "17", PrincipalID: "5"}
	task := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: "devkord", Author: reader, Readers: []agentcontract.Principal{reader}, ProviderContext: map[string]json.RawMessage{"agent_id": json.RawMessage(`"devkord"`)}, Text: "private text must not reach provider", Audience: agentcontract.Audience{Kind: "exact", Instance: reader.Namespace, ChannelID: chat, ChannelType: "secretary-private", Complete: true}, Delivery: agentcontract.Route{Connector: "secretary", Source: source, Chat: chat, Message: question}, Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC(), Revision: "role-1"}}
	task.ProviderContext["secretary_question"], _ = json.Marshal(question)
	if err := task.Seal(key); err != nil {
		t.Fatal(err)
	}
	if path := os.Getenv("SECRETARY_WITNESS_OUT"); path != "" {
		saved, err := json.Marshal(map[string]any{"invocation": task.InvocationID, "source": source, "subject": "17", "principal": 5, "chat": chat, "question": question, "digest": task.Confirmation.Digest, "agent": "devkord", "active": true})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, saved, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var denied atomic.Bool
	var confirmations atomic.Int32
	var issues atomic.Int32
	var revokeIDs []string
	witness := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+key ||
			r.Header.Get("X-Orpheus-Witness") != "secretary-private.v1" ||
			json.NewDecoder(r.Body).Decode(&m) != nil || !maps.Equal(m, map[string]string{
			"invocation_id": task.InvocationID.String(), "digest": task.Confirmation.Digest, "source": source,
			"subject": "17", "principal_id": "5", "chat": chat, "question": question, "agent": "devkord",
		}) {
			t.Error("unexpected witness request")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		confirmations.Add(1)
		if denied.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(agentcontract.Witness{InvocationID: task.InvocationID.String(), Digest: task.Confirmation.Digest, ObservedAt: time.Now().UTC()})
	})
	grant := testGrant()
	mux := http.NewServeMux()
	mux.Handle("/audience", witness)
	mux.HandleFunc("/provider", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		if strings.Contains(string(raw), task.Text) || strings.Contains(string(raw), "attachments") || strings.Contains(string(raw), "delivery") {
			t.Error("private task data sent to provider")
		}
		var op string
		_ = json.Unmarshal(body["operation"], &op)
		if op == "issue_assignment" {
			issues.Add(1)
			if path := os.Getenv("SECRETARY_FIXTURE_OUT"); path != "" {
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Error(err)
				}
			}
		}
		if op == "revoke" {
			var id string
			_ = json.Unmarshal(body["request_id"], &id)
			revokeIDs = append(revokeIDs, id)
			_, _ = w.Write([]byte(`{"revoked":true}`))
			return
		}
		_ = json.NewEncoder(w).Encode(grant)
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	cfg := Config{Protocol: agentcontract.Version, Endpoint: server.URL + "/provider", SecretEnv: "TEST_CORPORATE_KEY", AudienceEndpoint: server.URL + "/audience", AudienceSecretEnv: "TEST_CORPORATE_KEY", TokenFile: "~/.kord/run.token"}
	c := Client{HTTP: server.Client()}
	raw, _ := json.Marshal(task)
	a := session.AccessContext{Assignment: new(json.RawMessage(raw)), InvocationID: task.InvocationID, Subject: session.AccessSubject{Namespace: reader.Namespace, ID: reader.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: task.Confirmation.ObservedAt}
	if _, err := c.Issue(t.Context(), cfg, "kord", a); err == nil {
		t.Fatal("unregistered route accepted")
	}
	cfg.AudienceEndpoint = ""
	cfg.AudienceSecretEnv = ""
	cfg.AudienceConnectors = map[string]AudienceConnector{"secretary/" + source: {Endpoint: server.URL + "/audience", SecretEnv: "TEST_CORPORATE_KEY"}}
	wrong := cfg
	wrong.AudienceConnectors = map[string]AudienceConnector{"secretary/" + strings.Repeat("a", 32): cfg.AudienceConnectors["secretary/"+source]}
	if _, err := c.Issue(t.Context(), wrong, "kord", a); err == nil || confirmations.Load() != 0 || issues.Load() != 0 {
		t.Fatal("foreign installation reached a connector")
	}
	if err := c.ConfirmStoredAssignment(cfg, a, task.Confirmation.Digest); err == nil {
		t.Fatal("stored assignment replaced live confirmation")
	}
	for name, modify := range map[string]func(*agentcontract.Assignment){
		"text":      func(b *agentcontract.Assignment) { b.Text += "!" },
		"signature": func(b *agentcontract.Assignment) { b.Confirmation.Receipt = strings.Repeat("f", 64) },
		"chat": func(b *agentcontract.Assignment) {
			b.Delivery.Chat = uuid.NewString()
			b.Audience.ChannelID = b.Delivery.Chat
		},
		"digest": func(b *agentcontract.Assignment) { b.Confirmation.Digest = strings.Repeat("0", 64) },
	} {
		altered := task
		modify(&altered)
		data, err := json.Marshal(altered)
		if err != nil {
			t.Fatal(err)
		}
		access := a
		access.Assignment = new(json.RawMessage(data))
		if _, err = c.Issue(t.Context(), cfg, "kord", access); err == nil || confirmations.Load() != 0 || issues.Load() != 0 {
			t.Fatal("modified assignment reached witness", name)
		}
	}
	got, err := c.Issue(t.Context(), cfg, "kord", a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.RenewConfirmed(t.Context(), cfg, "kord", a, got, false); err != nil {
		t.Fatal(err)
	}
	denied.Store(true)
	if _, err = c.RenewConfirmed(t.Context(), cfg, "kord", a, got, false); err == nil {
		t.Fatal("renewed after account card denial")
	}
	if issues.Load() != 1 || confirmations.Load() != 3 {
		t.Fatal("incorrect confirmation lifecycle")
	}
	for range 2 {
		if err = c.Revoke(t.Context(), cfg, "kord", a.InvocationID, got); err != nil {
			t.Fatal(err)
		}
	}
	if len(revokeIDs) != 2 || revokeIDs[0] != revokeIDs[1] {
		t.Fatal("revocation is not idempotent")
	}
	cfg.AudienceEndpoint = "http://untrusted.invalid"
	before := confirmations.Load()
	if c.Confirm(t.Context(), cfg, "kord", a) == nil || confirmations.Load() != before {
		t.Fatal("invalid configuration reached connector")
	}
}
