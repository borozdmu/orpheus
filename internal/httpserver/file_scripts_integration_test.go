//go:build integration

package httpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/api"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func TestFileScriptRefresh(t *testing.T) {
	server, s := testServer(t)
	const initial = `{"allow_multiple_runs":true,"namespace":"telegram/example","external_key":"thread","configuration":{"agent":{"profile":"default"},"sandbox":{"template":"codex"},"hooks":{"before_run":"#!/bin/sh\n# original\n","after_run":"#!/bin/sh\n# collect\n"}},"messages":[{"text":"start"}]}`
	first := decodeHTTP[session.Acceptance](t, externalRequest(t, server, "POST", "/api/v1/sessions", initial, uuid.NewString(), 202))
	path := "/api/v1/sessions/" + first.SessionID.String()
	get := func() api.Session {
		return decodeHTTP[api.Session](t, externalRequest(t, server, "GET", path, "", "", 200))
	}
	start := get()
	list := decodeHTTP[api.SessionPage](t, externalRequest(t, server, "GET", "/api/v1/sessions", "", "", 200))
	if !start.FileScriptRefresh || len(list.Items) != 1 || !list.Items[0].FileScriptRefresh {
		t.Fatal("missing file script capability")
	}
	finishFileRun(t, s, first)
	hash := func(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }
	change := api.FileScripts{ExpectedBeforeRunSha256: hash(*start.Configuration.Hooks.BeforeRun), ExpectedAfterRunSha256: hash(*start.Configuration.Hooks.AfterRun), BeforeRun: "#!/bin/sh\n# install\n", AfterRun: "#!/bin/sh\n# export\n"}
	for _, view := range []api.Session{start, list.Items[0]} {
		if view.FileScriptBeforeRunSha256 == nil || *view.FileScriptBeforeRunSha256 != change.ExpectedBeforeRunSha256 {
			t.Fatal("missing connector program digest")
		}
	}
	body, err := json.Marshal(api.CreateRun{Messages: []api.TextMessage{{Text: "continue"}}, FileScripts: &change})
	if err != nil {
		t.Fatal(err)
	}
	key := uuid.NewString()
	post := func(request string, want int) []byte {
		return externalRequest(t, server, "POST", path+"/runs", request, key, want)
	}
	post(string(body), 403)
	s.Profiles.FileScriptUpdates = []config.FileScriptUpdate{{Connector: "telegram", PreviousBeforeRunSHA256: change.ExpectedBeforeRunSha256, PreviousAfterRunSHA256: change.ExpectedAfterRunSha256, BeforeRunSHA256: hash(change.BeforeRun), AfterRunSHA256: hash(change.AfterRun)}}
	post(strings.Replace(string(body), "install", "arbitrary", 1), 403)
	post(strings.Replace(string(body), "export", "arbitrary", 1), 403)
	post(strings.Replace(string(body), change.ExpectedBeforeRunSha256, hash("stale"), 1), 409)
	post(strings.Replace(string(body), change.ExpectedAfterRunSha256, hash("stale"), 1), 409)
	post(strings.Replace(string(body), `"file_scripts":{`, `"file_scripts":{"path":"../other",`, 1), 422)
	// The profile is resolved after the tentative write. Rejecting the run
	// must roll back both scripts and leave the request key reusable.
	post(`{"model_profile":"unknown",`+string(body[1:]), 422)
	if unchanged := get(); unchanged.LastRunID != first.RunID || !reflect.DeepEqual(unchanged.Configuration, start.Configuration) {
		t.Fatal("failed admission changed the session")
	}
	run := decodeHTTP[session.Acceptance](t, post(string(body), 202))
	got := get()
	want := start.Configuration
	want.Hooks.BeforeRun = &change.BeforeRun
	want.Hooks.AfterRun = &change.AfterRun
	if run.SessionID != first.SessionID || run.RunID == first.RunID || got.LastRunID != run.RunID || !reflect.DeepEqual(got.Configuration, want) || got.FileScriptBeforeRunSha256 == nil || *got.FileScriptBeforeRunSha256 != hash(change.BeforeRun) {
		t.Fatal("wrong session configuration after acceptance")
	}
	s.Profiles.FileScriptUpdates = nil
	if replay := decodeHTTP[session.Acceptance](t, post(string(body), 202)); replay != run {
		t.Fatal("retry duplicated run")
	}
	for _, different := range []string{strings.Replace(string(body), "install", "tamper", 1), strings.Replace(string(body), change.ExpectedAfterRunSha256, hash("stale"), 1), `{"messages":[{"text":"continue"}]}`} {
		if !strings.Contains(string(post(different, 409)), "idempotency_conflict") {
			t.Fatal("request key did not bind the pair")
		}
	}
	finishFileRun(t, s, run)
	back := api.FileScripts{
		ExpectedBeforeRunSha256: hash(change.BeforeRun), ExpectedAfterRunSha256: hash(change.AfterRun),
		BeforeRun: *start.Configuration.Hooks.BeforeRun, AfterRun: *start.Configuration.Hooks.AfterRun,
	}
	restore, err := json.Marshal(api.CreateRun{Messages: []api.TextMessage{{Text: "return"}}, FileScripts: &back})
	if err != nil {
		t.Fatal(err)
	}
	returnKey := uuid.NewString()
	externalRequest(t, server, "POST", path+"/runs", string(restore), returnKey, 403)
	s.Profiles.FileScriptUpdates = []config.FileScriptUpdate{{
		Connector: "telegram", PreviousBeforeRunSHA256: back.ExpectedBeforeRunSha256, PreviousAfterRunSHA256: back.ExpectedAfterRunSha256,
		BeforeRunSHA256: hash(back.BeforeRun), AfterRunSHA256: hash(back.AfterRun),
	}}
	returned := decodeHTTP[session.Acceptance](t, externalRequest(t, server, "POST", path+"/runs", string(restore), returnKey, 202))
	// Recover a delayed response for the upgrade after the approved rollback.
	if replay := decodeHTTP[session.Acceptance](t, post(string(body), 202)); replay != run {
		t.Fatal("old acceptance lost after rollback")
	}
	if restored := get(); restored.LastRunID != returned.RunID || !reflect.DeepEqual(restored.Configuration, start.Configuration) {
		t.Fatal("replay overwrote rollback")
	}
}

func finishFileRun(t *testing.T, s *store.Store, first session.Acceptance) {
	t.Helper()
	ctx := t.Context()
	if err := s.Mutate(ctx, first.SessionID, false, func(tx pgx.Tx, record *store.SessionRecord) error {
		run, err := store.GetRun(ctx, tx, first.SessionID, first.RunID)
		if err != nil {
			return err
		}
		return store.Finish(ctx, tx, record, &run, session.Completed, nil, nil)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestFileScriptRefreshSignedSource(t *testing.T) {
	for _, name := range []string{"telegram", "mattermost", "mattermost-previous", "telegram-skills", "mattermost-skills"} {
		t.Run(name, func(t *testing.T) {
			channel, withSkills := strings.CutSuffix(name, "-skills")
			connector, previous := strings.CutSuffix(channel, "-previous")
			server, s := testServer(t)
			ctx := t.Context()
			secret := strings.Repeat("c", 40)
			t.Setenv("TEST_SCRIPT_CONNECTOR", secret)
			var issues atomic.Int32
			var scopeChanged atomic.Bool
			mux := http.NewServeMux()
			mux.Handle("/owner", agentcontract.Handler(func() string { return secret }, func(context.Context, agentcontract.Assignment) error { return nil }))
			mux.HandleFunc("/issue", func(w http.ResponseWriter, _ *http.Request) {
				continuous := issues.Add(1) != 1 || !previous
				scope := "fixed"
				if scopeChanged.Load() {
					scope = "changed"
				}
				expires := time.Now().UTC().Add(240 * time.Second)
				_ = json.NewEncoder(w).Encode(servicecredentials.Grant{CredentialID: "grant", AccessToken: "fixture", ScopeKey: scope, ContinuousRun: continuous, ExpiresAt: expires, RunExpiresAt: expires.Add(900 * time.Second)})
			})
			issuer := httptest.NewTLSServer(mux)
			defer issuer.Close()
			s.CredentialClient.HTTP = issuer.Client()
			s.Profiles.Services = map[string]config.Service{"kord": {Name: "Service", Description: "Test", Provider: &servicecredentials.Config{Protocol: agentcontract.Version, Endpoint: issuer.URL + "/issue", SecretEnv: "TEST_SCRIPT_CONNECTOR", TokenFile: "~/.kord/run.token", AudienceEndpoint: issuer.URL + "/owner", AudienceSecretEnv: "TEST_SCRIPT_CONNECTOR"}}}
			external, channelType := "thread", "telegram-private"
			if connector == "mattermost" {
				external, channelType = "source:channel:room:thread:thread", "P"
			}
			actor := agentcontract.Principal{Namespace: "users", ID: "one", PrincipalID: "42"}
			access := func(source string) session.AccessContext {
				postID := uuid.NewString()
				if connector == "mattermost" {
					postID = strings.ReplaceAll(postID, "-", "")[:26]
				}
				task := agentcontract.Assignment{Schema: agentcontract.Version, ContinuousRun: true, InvocationID: uuid.New(), Agent: "mark", Author: actor, Readers: []agentcontract.Principal{actor}, Delivery: agentcontract.Route{Connector: connector, Source: source, Chat: "room", Thread: "thread", Message: postID}, Audience: agentcontract.Audience{Kind: "exact", Instance: "source", ChannelID: "room", ChannelType: channelType, Complete: true}, Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC()}, Text: "task"}
				if previous && issues.Load() == 0 {
					task.ContinuousRun = false
				}
				if err := task.Seal(secret); err != nil {
					t.Fatal(err)
				}
				encoded, err := json.Marshal(task)
				if err != nil {
					t.Fatal(err)
				}
				return session.AccessContext{Assignment: new(json.RawMessage(encoded)), InvocationID: task.InvocationID, Subject: session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: task.Confirmation.ObservedAt}
			}
			send := func(path, key string, body map[string]any, tamper bool, want int) session.Acceptance {
				t.Helper()
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				req, err := http.NewRequestWithContext(ctx, "POST", server.URL+path, bytes.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer key")
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Idempotency-Key", key)
				if !previous || path != "/api/v1/sessions" {
					if err := agentcontract.SignAssignmentRequest(req, secret); err != nil {
						t.Fatal(err)
					}
				}
				if tamper {
					req.Body = io.NopCloser(bytes.NewReader(bytes.Replace(raw, []byte("upgrade"), []byte("changed"), 1)))
				}
				resp, err := server.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				data, err := io.ReadAll(resp.Body)
				if err != nil || resp.StatusCode != want {
					t.Fatalf("want %d got %d: %s (%v)", want, resp.StatusCode, data, err)
				}
				if scopeChanged.Load() && decodeHTTP[api.ErrorResponse](t, data).Error.Code != "service_scope_changed" {
					t.Fatal("expected a confirmed scope change")
				}
				if want != 202 {
					return session.Acceptance{}
				}
				return decodeHTTP[session.Acceptance](t, data)
			}
			oldBefore, oldAfter := "#!/bin/sh\n# prepare\n", "#!/bin/sh\n# collect\n"
			hash := func(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }
			change := api.FileScripts{ExpectedBeforeRunSha256: hash(oldBefore), ExpectedAfterRunSha256: hash(oldAfter), BeforeRun: "#!/bin/sh\n# upgrade\n", AfterRun: "#!/bin/sh\n# export\n"}
			if withSkills {
				manifest := `{"files":[{"path":"report/SKILL.md","previous_sha256":"","content":"report"}]}`
				marker := "\n# orpheus-skills-sha256=" + hash(manifest) + "\n"
				change.BeforeRun = strings.Replace(change.BeforeRun, "\n", marker, 1)
				change.AfterRun = strings.Replace(change.AfterRun, "\n", marker, 1)
				s.Profiles.SkillBundles = []config.SkillBundle{{
					Namespace: connector + "/test", Profile: "default", Template: "codex",
					BeforeRunSHA256: hash(change.BeforeRun), AfterRunSHA256: hash(change.AfterRun), Manifest: manifest,
				}}
			}
			s.Profiles.FileScriptUpdates = []config.FileScriptUpdate{{Connector: connector, PreviousBeforeRunSHA256: change.ExpectedBeforeRunSha256, PreviousAfterRunSHA256: change.ExpectedAfterRunSha256, BeforeRunSHA256: hash(change.BeforeRun), AfterRunSHA256: hash(change.AfterRun)}}
			messages := []session.TextMessage{{Text: "task"}}
			initial := map[string]any{"namespace": connector + "/test", "external_key": external, "allow_multiple_runs": true, "configuration": map[string]any{"agent": map[string]string{"profile": "default"}, "sandbox": map[string]any{"template": "codex", "services": []string{"kord"}}, "hooks": session.HooksInput{BeforeRun: &oldBefore, AfterRun: &oldAfter}}, "messages": messages, "access_context": access("source")}
			first := send("/api/v1/sessions", uuid.NewString(), initial, false, 202)
			finishFileRun(t, s, first)
			path := "/api/v1/sessions/" + first.SessionID.String() + "/runs"
			bad := change
			bad.AfterRun += "# edited"
			body := map[string]any{"access_context": access("source"), "messages": messages, "file_scripts": bad}
			reserve := func() string {
				t.Helper()
				key := uuid.NewString()
				if connector == "mattermost" {
					claimSignedFileScripts(t, server, first.SessionID, key, body, secret)
				}
				return key
			}
			badKey := reserve()
			send(path, badKey, body, false, 403)
			if connector == "mattermost" {
				send(path, badKey, body, false, 409)
			}
			body["file_scripts"] = change
			send(path, uuid.NewString(), body, true, 403)
			if issues.Load() != 1 {
				t.Fatal("unapproved update reached issuer")
			}
			body["access_context"] = access("another")
			foreignKey := reserve()
			send(path, foreignKey, body, false, 403)
			if connector == "mattermost" {
				stale := change
				stale.ExpectedBeforeRunSha256 = hash("stale")
				body["access_context"], body["file_scripts"] = access("source"), stale
				send(path, reserve(), body, false, 409)

				body["access_context"], body["file_scripts"] = access("source"), change
				scopeKey := reserve()
				scopeChanged.Store(true)
				send(path, scopeKey, body, false, 409)
				scopeChanged.Store(false)
				checkScriptRefusal(t, s, first, scopeKey)
				if !previous {
					// Fail at COMMIT, after INSERT succeeded. Only the test's
					// private schema contains this deferred trigger.
					if _, err := s.Pool.Exec(ctx, `
                        CREATE FUNCTION fail_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
                        BEGIN RAISE EXCEPTION 'fixture commit failure'; END; $$;
                        CREATE CONSTRAINT TRIGGER fail_receipt AFTER INSERT ON operations
                        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
                        WHEN (NEW.kind = 'mattermost_model_refusal') EXECUTE FUNCTION fail_receipt();`); err != nil {
						t.Fatal(err)
					}
					g := access("source")
					send(path, uuid.NewString(), map[string]any{"access_context": g, "messages": []session.TextMessage{signedScriptMessage(t, g)}, "model_profile": "default--removed"}, false, 503)
					if _, err := s.Pool.Exec(ctx, "DROP TRIGGER fail_receipt ON operations"); err != nil {
						t.Fatal(err)
					}
					initialView := decodeHTTP[api.Session](t, externalRequest(t, server, "GET", strings.TrimSuffix(path, "/runs"), "", "", 200))
					if initialView.LastRunID != first.RunID || initialView.ModelRefusals == nil || len(*initialView.ModelRefusals) != 0 {
						t.Fatal("uncommitted refusal changed history")
					}
					// Simulate losing the 422 at the receiver. Read the journal
					// through a separate request before admitting fresh input.
					for _, refresh := range []bool{false, true} {
						grant := access("source")
						msg := signedScriptMessage(t, grant)
						refused := map[string]any{"access_context": grant, "messages": []session.TextMessage{msg}, "model_profile": "default--removed"}
						id := uuid.NewString()
						if refresh {
							refused["file_scripts"] = change
							claimSignedFileScripts(t, server, first.SessionID, id, refused, secret)
						}
						send(path, id, refused, false, 422)
						if !refresh {
							// Even a different key and compatible profile cannot
							// turn the same refused post version into a run.
							delete(refused, "model_profile")
							send(path, uuid.NewString(), refused, false, 409)
						}
						expected := 1
						if refresh {
							expected++
						}
						for range 2 {
							view := decodeHTTP[api.Session](t, externalRequest(t, server, "GET", strings.TrimSuffix(path, "/runs"), "", "", 200))
							if view.LastRunID != first.RunID || view.FileScriptBeforeRunSha256 == nil || *view.FileScriptBeforeRunSha256 != hash(oldBefore) || view.ModelRefusals == nil || len(*view.ModelRefusals) != expected {
								t.Fatal("missing durable refusal or partial run/script change", refresh)
							}
							r := (*view.ModelRefusals)[expected-1]
							if r.RequestKey.String() != id || r.Revision != "1:9c96d108040d6bbad9e06ed69f350cc3c3fce0730c649260852ab302d399747c" || r.InputHash != hash(msg.Text) || "mm:v1:source:thread:"+r.Anchor != *msg.ExternalKey ||
								len(r.Versions) != 1 || r.Versions[0].ID != r.Anchor || r.Versions[0].EditAt != 123 || r.Versions[0].Sha256 != hash("edited") {
								t.Fatal("refusal was not bound to the exact post version")
							}
						}
					}
				}
			}
			nextAccess := access("source")
			body["access_context"] = nextAccess
			before := issues.Load()
			key := reserve()
			next := send(path, key, body, false, 202)
			replay := send(path, key, body, false, 202)
			saved, err := s.ServiceCredentials(ctx, first.SessionID, next.RunID)
			if err != nil || replay != next || issues.Load() != before+1 || !saved.ContinuousRun() || saved.Context.InvocationID != nextAccess.InvocationID {
				t.Fatal("lost authority or repeated issuance", err)
			}
			if connector == "mattermost" {
				entries := decodeHTTP[api.Session](t, externalRequest(t, server, "GET", strings.TrimSuffix(path, "/runs"), "", "", 200)).FileScriptAttempts
				count := 5
				if !previous {
					count++
				}
				if entries == nil || len(*entries) != count || (*entries)[count-1].Status != "confirmed" || (*entries)[count-1].RequestKey.String() != key || (*entries)[count-1].Reason != nil {
					t.Fatal("missing failure or confirmed admission")
				}
			}
		})
	}
}
