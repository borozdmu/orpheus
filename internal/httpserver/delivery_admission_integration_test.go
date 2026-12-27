//go:build integration

package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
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

func TestOrdinaryDeliveryAdmission(t *testing.T) {
	for _, ch := range []string{"P", "G", "D", "O"} {
		t.Run(ch, func(t *testing.T) { testOrdinaryDeliveryAdmission(t, ch) })
	}
}

func testOrdinaryDeliveryAdmission(t *testing.T, channel string) {
	server, s := testServer(t)
	ctx := t.Context()
	secret := strings.Repeat("k", 40)
	t.Setenv("DELIVERY_WITNESS", secret)
	t.Setenv("DELIVERY_ISSUER", strings.Repeat("i", 40))
	var checks, issues, renewals atomic.Int32
	var changed atomic.Bool
	team := ""
	if channel == "P" {
		team = strings.Repeat("x", 26)
	}
	actor := agentcontract.Principal{Namespace: "mm", ID: "owner", PrincipalID: "42"}
	readers := []agentcontract.Principal{actor, {Namespace: "mm", ID: "peer", PrincipalID: "43"}}
	audience := agentcontract.Audience{Kind: "exact", Instance: "source", ChannelID: "room", ChannelType: channel, Complete: true}
	if channel == "O" {
		audience.Kind = "team-current"
		audience.Groups = []agentcontract.AudienceGroup{{Instance: "source", TeamID: "team", Revision: "1"}}
	}
	mux := http.NewServeMux()
	mux.Handle("/owner", agentcontract.Handler(func() string { return secret }, func(_ context.Context, a agentcontract.Assignment) error {
		checks.Add(1)
		if !a.DeliveryJournal || a.RetainsPermissions() || a.MattermostTeamID != team || a.Audience.ChannelType != channel || !slices.Equal(a.Readers, readers) {
			t.Error("wrong assignment at witness")
		}
		if changed.Load() {
			return errors.New("current audience changed")
		}
		return nil
	}))
	grant := servicecredentials.Grant{CredentialID: "grant", AccessToken: "fixture", ScopeKey: "fixed", ExpiresAt: time.Now().UTC().Add(280 * time.Second), RunExpiresAt: time.Now().UTC().Add(1000 * time.Second)}
	mux.HandleFunc("/issue", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		raw, _ := json.Marshal(body)
		if bytes.Contains(raw, []byte("delivery_journal")) || bytes.Contains(raw, []byte("mattermost_team_id")) || body["retain_assignment"] != nil || body["continuous_run"] != nil || body["run_window_seconds"] != nil || body["schedule_retention"] != nil {
			t.Error("unexpected grant request")
		}
		op := string(body["operation"])
		if channel == "G" && op == `"issue_assignment"` {
			if string(body["current_group"]) != "true" || checks.Load() != 1 {
				t.Error("missing current_group after confirmation")
			}
		} else if _, ok := body["current_group"]; ok {
			t.Error("unexpected current_group")
		}
		switch op {
		case `"issue_assignment"`:
			var sent struct {
				Audience     agentcontract.Audience     `json:"audience"`
				Readers      []agentcontract.Principal  `json:"readers"`
				Confirmation agentcontract.Confirmation `json:"confirmation"`
			}
			if json.Unmarshal(body["assignment"], &sent) != nil || sent.Audience.ChannelType != channel || sent.Audience.Kind != audience.Kind || !sent.Audience.Complete || !slices.Equal(sent.Readers, readers) || sent.Confirmation.Digest == "" {
				t.Error("wrong assignment projection")
			}
			_, present := body["current_group"]
			t.Logf("issue_assignment channel=%s readers=%d current_group present=%t", channel, len(sent.Readers), present)
			issues.Add(1)
		case `"renew"`:
			renewals.Add(1)
		default:
			t.Error("unexpected request")
		}
		_ = json.NewEncoder(w).Encode(grant)
	})
	issuer := httptest.NewTLSServer(mux)
	defer issuer.Close()
	s.CredentialClient.HTTP = issuer.Client()
	cfg := &servicecredentials.Config{Protocol: agentcontract.Version, Endpoint: issuer.URL + "/issue", SecretEnv: "DELIVERY_ISSUER", TokenFile: "~/.kord/run.token", AudienceConnectors: map[string]servicecredentials.AudienceConnector{"mattermost/source": {Endpoint: issuer.URL + "/owner", SecretEnv: "DELIVERY_WITNESS"}}}
	s.Profiles.Services = map[string]config.Service{"kord": {Name: "Kord", Description: "Test source", Provider: cfg}}
	a := agentcontract.Assignment{
		Schema: agentcontract.Version, DeliveryJournal: true, MattermostTeamID: team,
		InvocationID: uuid.New(), Agent: "new-agent", Author: actor, Readers: readers, Text: "request",
		Delivery: agentcontract.Route{Connector: "mattermost", Source: "source", Chat: "room", Thread: "root", Message: "post"},
		Audience: audience, Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC()},
	}
	if err := a.Seal(secret); err != nil {
		t.Fatal(err)
	}
	signed, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	user := session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}
	access := session.AccessContext{Assignment: new(json.RawMessage(signed)), InvocationID: a.InvocationID, Subject: user, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: a.Confirmation.ObservedAt}
	body, err := json.Marshal(map[string]any{"namespace": "mattermost/participant", "external_key": "source:channel:room:thread:root", "messages": []session.TextMessage{{Text: a.Text}}, "configuration": map[string]any{"agent": map[string]string{"profile": "default"}, "sandbox": map[string]any{"template": "codex", "services": []string{"kord"}}}, "access_context": access})
	if err != nil {
		t.Fatal(err)
	}
	changed.Store(true)
	externalRequest(t, server, "POST", "/api/v1/sessions", string(body), uuid.NewString(), 403)
	if checks.Swap(0) != 1 || issues.Load() != 0 {
		t.Fatal("unconfirmed admission reached issuer")
	}
	changed.Store(false)
	id := uuid.NewString()
	admit := func() session.Acceptance {
		return decodeHTTP[session.Acceptance](t, externalRequest(t, server, "POST", "/api/v1/sessions", string(body), id, 202))
	}
	run := admit()
	if admit() != run {
		t.Fatal("duplicate run")
	}
	state, err := s.ServiceCredentials(ctx, run.SessionID, run.RunID)
	if err != nil {
		t.Fatal(err)
	}
	saved := state.Entries["kord"].Grant
	if state.RetainedAssignment || state.ContinuousRun() || state.ScheduleProof != nil || saved.ScopeKey != grant.ScopeKey || !saved.ExpiresAt.Equal(grant.ExpiresAt) || !saved.RunExpiresAt.Equal(grant.RunExpiresAt) {
		t.Fatal("grant changed")
	}
	if s.CredentialClient.ConfirmStoredAssignment(*cfg, state.Context, a.Confirmation.Digest) == nil {
		t.Fatal("receipt authorized retained access")
	}
	if _, err = s.CredentialClient.RenewConfirmed(ctx, *cfg, "kord", state.Context, saved, state.RetainedForService("kord")); err != nil || renewals.Load() != 1 || checks.Load() != 2 {
		t.Fatal("renewal without fresh witness", err)
	}
	changed.Store(true)
	if _, err = s.CredentialClient.RenewConfirmed(ctx, *cfg, "kord", state.Context, saved, state.RetainedForService("kord")); err == nil || renewals.Load() != 1 || checks.Load() != 3 {
		t.Fatal("changed audience reached issuer", err)
	}
	// Delivery records belong to the original run; no credential is renewed.
	post := func() bool {
		raw := []byte(`{"action":"claim","part_id":"` + strings.Repeat("b", 64) + `","part":0,"parts":1}`)
		req, err := http.NewRequestWithContext(ctx, "POST", server.URL+agentcontract.DeliveryPath(run.SessionID, run.RunID), bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer key")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", uuid.NewString())
		if err = agentcontract.SignDeliveryRequest(req, secret, run.SessionID, run.RunID); err != nil {
			t.Fatal(err)
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var d session.DeliveryDecision
		if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&d) != nil {
			t.Fatal("claim", resp.StatusCode)
		}
		return d.Send
	}
	if !post() || post() || issues.Load() != 1 || checks.Load() != 3 || renewals.Load() != 1 {
		t.Fatal("repeated delivery, witness or grant", issues.Load(), checks.Load())
	}
}
