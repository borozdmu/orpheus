//go:build integration

package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestReportSessionRequiresCompleteConnectorEnvelope(t *testing.T) {
	server, s := testServer(t)
	secret := strings.Repeat("k", 40)
	t.Setenv("REPORT_WITNESS", secret)
	t.Setenv("REPORT_ISSUER", strings.Repeat("i", 40))
	mux := http.NewServeMux()
	mux.Handle("/owner", agentcontract.Handler(func() string { return secret }, func(context.Context, agentcontract.Assignment) error { return nil }))
	mux.HandleFunc("/issue", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(servicecredentials.Grant{CredentialID: "grant", AccessToken: "fixture", ScopeKey: "fixed", ExpiresAt: time.Now().Add(280 * time.Second), RunExpiresAt: time.Now().Add(1000 * time.Second)})
	})
	issuer := httptest.NewTLSServer(mux)
	defer issuer.Close()
	s.CredentialClient.HTTP = issuer.Client()
	s.Profiles.Services = map[string]config.Service{"kord": {Name: "Kord", Description: "Report source", Provider: &servicecredentials.Config{Protocol: agentcontract.Version, Endpoint: issuer.URL + "/issue", SecretEnv: "REPORT_ISSUER", TokenFile: "~/.kord/run.token", AudienceConnectors: map[string]servicecredentials.AudienceConnector{"mattermost/source": {Endpoint: issuer.URL + "/owner", SecretEnv: "REPORT_WITNESS"}}}}}
	actor := agentcontract.Principal{Namespace: "mm", ID: "owner", PrincipalID: "42"}
	a := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: "mark", Author: actor, Readers: []agentcontract.Principal{actor}, Delivery: agentcontract.Route{Connector: "mattermost", Source: "source", Chat: "room", Thread: "root", Message: "request"}, Audience: agentcontract.Audience{Kind: "exact", Instance: "source", ChannelID: "room", ChannelType: "P", Complete: true}, Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC()}, ReportJob: &agentcontract.ReportJob{JobID: uuid.New(), BindingSHA256: strings.Repeat("a", 64), InputSHA256: agentcontract.ReportInputSHA256("continue")}}
	if err := a.Seal(secret); err != nil {
		t.Fatal(err)
	}
	signed, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(signed)
	user := session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}
	body := map[string]any{"allow_multiple_runs": false, "configuration": map[string]any{"agent": map[string]string{"profile": "default", "instructions": "prepared calculation"}, "sandbox": map[string]any{"template": "codex", "services": []string{"kord"}}, "limits": map[string]int{"run_timeout_seconds": 1200}}, "messages": []map[string]string{{"text": "continue"}}, "access_context": session.AccessContext{Assignment: &raw, InvocationID: a.InvocationID, Subject: user, AllowedInputSubjects: []session.AccessSubject{user}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: a.Confirmation.ObservedAt}}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	key := uuid.NewString()
	mk := func(data []byte, id string) *http.Request {
		r, err := http.NewRequestWithContext(t.Context(), "POST", server.URL+"/api/v1/sessions", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer key")
		r.Header.Set("Idempotency-Key", id)
		return r
	}
	original := mk(encoded, key)
	if err := agentcontract.SignReportRequest(original, secret); err != nil {
		t.Fatal(err)
	}
	send := func(r *http.Request, want int) {
		resp, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		data, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want {
			t.Fatalf("status %d, response %s", resp.StatusCode, data)
		}
	}
	send(mk(encoded, key), 403)
	for _, other := range []*http.Request{mk(bytes.Replace(encoded, []byte("prepared calculation"), []byte("other calculation"), 1), key), mk(encoded, uuid.NewString())} {
		other.Header.Set(agentcontract.ReportRequestHeader, original.Header.Get(agentcontract.ReportRequestHeader))
		send(other, 403)
	}
	// A trusted input filter can transform the signed text after wire verification.
	var filtered atomic.Int32
	masker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		filtered.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"masked_texts": []string{"filtered input", "filtered instructions"}})
	}))
	defer masker.Close()
	profile := s.Profiles.Profiles["default"]
	profile.MaskInput = true
	s.Profiles.Profiles["default"] = profile
	s.Profiles.InputMasker = config.InputMasker{URL: masker.URL, TimeoutSeconds: 5}
	send(original, 202)
	if filtered.Load() != 1 {
		t.Fatal("report missed the trusted input filter")
	}
}
