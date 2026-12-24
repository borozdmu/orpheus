//go:build integration

package httpserver

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/client"
	"github.com/orpheus-agents/orpheus/internal/api"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func claimSignedFileScripts(t *testing.T, server *httptest.Server, sid uuid.UUID, key string, body map[string]any, secret string) {
	t.Helper()
	message := signedScriptMessage(t, body["access_context"].(session.AccessContext))
	anchor := strings.TrimPrefix(*message.ExternalKey, "mm:v1:source:thread:")
	body["messages"] = []session.TextMessage{message}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	claim := client.FileScriptClaim{Anchor: anchor, TriggerPostIds: []string{anchor}, RequestSha256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	params := client.ClaimFileScriptAttemptParams{IdempotencyKey: uuid.MustParse(key)}
	apiClient, err := client.NewClientWithResponses(server.URL, client.WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		signingKey string
		status     int
		submit     bool
	}{
		{"", 403, false}, {strings.Repeat("x", 40), 403, false}, {secret, 200, true}, {secret, 200, false},
	} {
		response, err := apiClient.ClaimFileScriptAttemptWithResponse(t.Context(), sid, &params, claim, func(_ context.Context, req *http.Request) error {
			req.Header.Set("Authorization", "Bearer key")
			if test.signingKey == "" {
				return nil
			}
			return agentcontract.SignFileScriptAttemptRequest(req, test.signingKey, sid)
		})
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode() != test.status || test.status == 200 && (response.JSON200 == nil || response.JSON200.Submit != test.submit) {
			t.Fatalf("signed file script permission: got %d, want %d submit=%v", response.StatusCode(), test.status, test.submit)
		}
	}
}

func TestFileScriptAttemptRestart(t *testing.T) {
	server, s := testServer(t)
	const initial = `{"allow_multiple_runs":true,"namespace":"mattermost/example","external_key":"source:channel:room:thread:thread","configuration":{"agent":{"profile":"default"},"sandbox":{"template":"codex"},"hooks":{"before_run":"#!/bin/sh\n# original\n","after_run":"#!/bin/sh\n# collect\n"}},"messages":[{"text":"start"}]}`
	first := decodeHTTP[session.Acceptance](t, externalRequest(t, server, "POST", "/api/v1/sessions", initial, uuid.NewString(), 202))
	finishFileRun(t, s, first)
	path := "/api/v1/sessions/" + first.SessionID.String()
	hash := func(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }
	change := api.FileScripts{ExpectedBeforeRunSha256: hash("#!/bin/sh\n# original\n"), ExpectedAfterRunSha256: hash("#!/bin/sh\n# collect\n"), BeforeRun: "#!/bin/sh\n# upgrade\n", AfterRun: "#!/bin/sh\n# export\n"}
	s.Profiles.FileScriptUpdates = []config.FileScriptUpdate{{Connector: "mattermost", PreviousBeforeRunSHA256: change.ExpectedBeforeRunSha256, PreviousAfterRunSHA256: change.ExpectedAfterRunSha256, BeforeRunSHA256: hash(change.BeforeRun), AfterRunSHA256: hash(change.AfterRun)}}
	const messages = `[{"text":"private text","external_key":"mm:v1:source:thread:post","metadata":{"workflow":"example","source":"source","channel":"room","root":"thread","anchor":"post","trigger_post_ids":["post","other"]}}]`
	scripts, err := json.Marshal(change)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"messages":` + messages + `,"file_scripts":` + string(scripts) + `}`
	key := uuid.NewString()
	claim := `{"anchor":"post","trigger_post_ids":["post","other"],"request_sha256":"` + hash(body) + `"}`
	reserve := func(input, id string) bool {
		t.Helper()
		var decision struct{ Submit bool }
		if err := json.Unmarshal(externalRequest(t, server, "POST", path+"/file-script-attempts", input, id, 200), &decision); err != nil {
			t.Fatal(err)
		}
		return decision.Submit
	}
	var wins atomic.Int32
	var group sync.WaitGroup
	for range 6 {
		group.Go(func() {
			if reserve(claim, key) {
				wins.Add(1)
			}
		})
	}
	group.Wait()
	if wins.Load() != 1 {
		t.Fatal("concurrent permissions", wins.Load())
	}
	// Discard the response without sending. Rebuild the HTTP API over the same journal.
	handler, err := Handler(s, t.Context())
	if err != nil {
		t.Fatal(err)
	}
	server.Close()
	server = httptest.NewServer(handler)
	defer server.Close()
	if reserve(claim, key) || reserve(strings.ReplaceAll(claim, "post\"", "changed\""), uuid.NewString()) {
		t.Fatal("lost response or reshuffled posts reopened the attempt")
	}
	externalRequest(t, server, "POST", path+"/runs", strings.Replace(body, "private text", "different", 1), key, 409)
	externalRequest(t, server, "POST", path+"/runs", body, uuid.NewString(), 409)
	// Fail the last insert after the tentative script, history and receipt
	// writes. The reservation must survive, but the run must not.
	nextKey := uuid.NewString()
	move := strings.NewReplacer("post\"", "fresh\"", "other\"", "new\"")
	nextBody := move.Replace(body)
	nextClaim := strings.Replace(move.Replace(claim), hash(body), hash(nextBody), 1)
	externalRequest(t, server, "POST", path+"/runs", nextBody, nextKey, 409)
	if !reserve(nextClaim, nextKey) {
		t.Fatal("independent input blocked")
	}
	if _, err := s.Pool.Exec(t.Context(), "ALTER TABLE idempotency_keys ADD CONSTRAINT fixture_failure CHECK (operation <> 'run')"); err != nil {
		t.Fatal(err)
	}
	externalRequest(t, server, "POST", path+"/runs", nextBody, nextKey, 503)
	if _, err := s.Pool.Exec(t.Context(), "ALTER TABLE idempotency_keys DROP CONSTRAINT fixture_failure"); err != nil {
		t.Fatal(err)
	}
	externalRequest(t, server, "POST", path+"/runs", nextBody, nextKey, 409)
	view := decodeHTTP[api.Session](t, externalRequest(t, server, "GET", path, "", "", 200))
	if view.LastRunID != first.RunID || view.FileScriptBeforeRunSha256 == nil || *view.FileScriptBeforeRunSha256 != change.ExpectedBeforeRunSha256 ||
		view.FileScriptAttempts == nil || len(*view.FileScriptAttempts) != 2 || (*view.FileScriptAttempts)[1].Status != "sending" || reserve(nextClaim, nextKey) {
		t.Fatal("late write failure lost the attempt or committed the run")
	}
	if _, err := s.Pool.Exec(t.Context(), "UPDATE sessions SET sandbox_state = 'deleted' WHERE id = $1", first.SessionID); err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{path, "/api/v1/sessions?namespace=mattermost%2Fexample"} {
		raw := string(externalRequest(t, server, "GET", url, "", "", 200))
		if !strings.Contains(raw, `"file_script_attempts":[{`) || !strings.Contains(raw, key) || !strings.Contains(raw, `"status":"pending"`) ||
			strings.Contains(raw, "private text") || strings.Contains(raw, hash(body)) {
			t.Fatal("missing or overexposed reservation in deleted session")
		}
	}
	// The same triggers cannot move into a new workspace without file scripts.
	retry := strings.Replace(initial, `[{"text":"start"}]`, messages, 1)
	externalRequest(t, server, "POST", "/api/v1/sessions", retry, uuid.NewString(), 409)
	externalRequest(t, server, "POST", "/api/v1/sessions", strings.Replace(initial, `"text":"start"`, `"text":"start","external_key":"mm:v1:source:thread:post"`, 1), uuid.NewString(), 409)
	externalRequest(t, server, "POST", "/api/v1/sessions", strings.ReplaceAll(retry, "post\"", "fresh\""), uuid.NewString(), 409)
	externalRequest(t, server, "POST", "/api/v1/sessions", move.Replace(retry), uuid.NewString(), 409)
	externalRequest(t, server, "POST", "/api/v1/sessions", strings.NewReplacer("post\"", "unrelated\"", "other\"", "separate\"").Replace(retry), uuid.NewString(), 202)
}

func TestFileScriptAttemptTransfer(t *testing.T) {
	server, s := testServer(t)
	for _, kind := range []string{"initial", "clarification"} {
		initial := `{"allow_multiple_runs":true,"namespace":"mattermost/example","external_key":"source:channel:room:thread:` + kind + `","configuration":{"agent":{"profile":"default"},"sandbox":{"template":"codex"}},"messages":[{"text":"start","metadata":{"submission_kind":"` + kind + `","anchor":"post","trigger_post_ids":["post"]}}]}`
		first := decodeHTTP[session.Acceptance](t, externalRequest(t, server, "POST", "/api/v1/sessions", initial, uuid.NewString(), 202))
		// Finishing before the worker reads the input marks it rejected. Only a
		// pending clarification can be transferred by the native receiver.
		finishFileRun(t, s, first)
		claim := `{"anchor":"post","trigger_post_ids":["post"],"request_sha256":"` + strings.Repeat("a", 64) + `"}`
		path := agentcontract.FileScriptAttemptPath(first.SessionID)
		got := decodeHTTP[api.FileScriptDecision](t, externalRequest(t, server, "POST", path, claim, uuid.NewString(), 200))
		if got.Submit != (kind == "clarification") {
			t.Fatal("incorrect transfer permission", kind)
		}
		if decodeHTTP[api.FileScriptDecision](t, externalRequest(t, server, "POST", path, claim, uuid.NewString(), 200)).Submit {
			t.Fatal("repeated transfer")
		}
	}
}

// Rebuild the HTTP handler over the same journal before checking either client view.
func checkScriptRefusal(t *testing.T, s *store.Store, first session.Acceptance, scopeKey string) {
	t.Helper()
	ctx := t.Context()
	handler, err := Handler(s, ctx)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	apiClient, err := client.NewClientWithResponses(server.URL, client.WithHTTPClient(server.Client()), client.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
		req.Header.Set("Authorization", "Bearer key")
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	one, err := apiClient.GetSessionWithResponse(ctx, first.SessionID)
	if err != nil || one.JSON200 == nil {
		t.Fatal("get session", err)
	}
	page, err := apiClient.ListSessionsWithResponse(ctx, &client.ListSessionsParams{Namespace: new("mattermost/test")})
	if err != nil || page.JSON200 == nil || len(page.JSON200.Items) != 1 {
		t.Fatal("list sessions", err)
	}
	for _, view := range []client.Session{*one.JSON200, page.JSON200.Items[0]} {
		if view.LastRunID != first.RunID || view.FileScriptAttempts == nil || len(*view.FileScriptAttempts) != 4 {
			t.Fatal("refusal changed the run or lost a receipt")
		}
		found := false
		for _, attempt := range *view.FileScriptAttempts {
			if attempt.Status != client.FileScriptAttemptStatusFailed {
				t.Fatal("expected a failed attempt")
			}
			if attempt.RequestKey.String() == scopeKey {
				found = true
				if attempt.Reason == nil || *attempt.Reason != client.FileScriptAttemptReasonServiceScopeChanged {
					t.Fatal("lost confirmed scope change after restart")
				}
			} else if attempt.Reason != nil {
				t.Fatal("other refusal reported a scope change")
			}
		}
		if !found {
			t.Fatal("missing reserved request")
		}
	}
	var exact bool
	err = s.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE result IS NOT NULL)=1 AND
 count(*) FILTER (WHERE parameters->>'request_key'=$2 AND result='{"reason":"service_scope_changed"}'::jsonb)=1
 FROM operations WHERE session_id=$1 AND kind='mattermost_file_scripts'`, first.SessionID, scopeKey).Scan(&exact)
	if err != nil || !exact {
		t.Fatal("unexpected refusal data in journal", err)
	}
}

func signedScriptMessage(t *testing.T, access session.AccessContext) session.TextMessage {
	t.Helper()
	task, err := agentcontract.Decode(*access.Assignment)
	if err != nil {
		t.Fatal(err)
	}
	anchor := task.Delivery.Message
	metadata, err := json.Marshal(map[string]any{"source": "source", "workflow": "test", "channel": "room", "root": "thread", "anchor": anchor, "trigger_post_ids": []string{anchor},
		"revision": "1:9c96d108040d6bbad9e06ed69f350cc3c3fce0730c649260852ab302d399747c", "versions": []session.RefusedVersion{{ID: anchor, EditAt: 123, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("edited")))}}})
	if err != nil {
		t.Fatal(err)
	}
	return session.TextMessage{Text: "task", ExternalKey: new("mm:v1:source:thread:" + anchor), Metadata: metadata}
}
