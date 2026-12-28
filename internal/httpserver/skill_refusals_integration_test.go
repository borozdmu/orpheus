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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/api"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func TestMattermostSkillRefusalRestart(t *testing.T) {
	t.Run("invalid_input", func(t *testing.T) { testSkillRefusal(t, "", false) })
	for _, reason := range []string{"file_script_attempt_conflict", "session_unavailable"} {
		t.Run(reason, func(t *testing.T) { testSkillRefusal(t, reason, false) })
		t.Run(reason+"_commit_failure", func(t *testing.T) { testSkillRefusal(t, reason, true) })
	}
}

type refusalFixture struct {
	server         *httptest.Server
	store          *store.Store
	secret         string
	encode         func(any) []byte
	access         func(string, string) session.AccessContext
	post           func(string, uuid.UUID, []byte, string, ...int) []byte
	first          session.Acceptance
	initial        map[string]any
	hash           func(string) string
	before, bundle string
	change         api.FileScripts
}

func newRefusalFixture(t *testing.T) *refusalFixture {
	t.Helper()
	ctx := t.Context()
	server, s := testServer(t)
	f := &refusalFixture{server: server, store: s}
	secret := strings.Repeat("c", 40)
	t.Setenv("TEST_SKILL_CONNECTOR", secret)
	mux := http.NewServeMux()
	mux.Handle("/owner", agentcontract.Handler(func() string { return secret }, func(context.Context, agentcontract.Assignment) error { return nil }))
	mux.HandleFunc("/issue", func(w http.ResponseWriter, _ *http.Request) {
		expires := time.Now().UTC().Add(240 * time.Second)
		_ = json.NewEncoder(w).Encode(servicecredentials.Grant{CredentialID: "grant", AccessToken: "fixture", ScopeKey: "fixed", ContinuousRun: true, ExpiresAt: expires, RunExpiresAt: expires.Add(900 * time.Second)})
	})
	issuer := httptest.NewTLSServer(mux)
	t.Cleanup(issuer.Close)
	s.CredentialClient.HTTP = issuer.Client()
	s.Profiles.Services = map[string]config.Service{"kord": {Name: "Service", Description: "Test", Provider: &servicecredentials.Config{
		Protocol: agentcontract.Version, Endpoint: issuer.URL + "/issue", SecretEnv: "TEST_SKILL_CONNECTOR", TokenFile: "~/.kord/run.token",
		AudienceEndpoint: issuer.URL + "/owner", AudienceSecretEnv: "TEST_SKILL_CONNECTOR",
	}}}
	encode := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	access := func(post, text string) session.AccessContext {
		t.Helper()
		actor := agentcontract.Principal{Namespace: "users", ID: "one", PrincipalID: "42"}
		task := agentcontract.Assignment{
			Schema: agentcontract.Version, ContinuousRun: true, InvocationID: uuid.NewSHA1(uuid.NameSpaceOID, []byte(post)), Agent: "mark", Author: actor, Readers: []agentcontract.Principal{actor},
			Delivery:     agentcontract.Route{Connector: "mattermost", Source: "source", Chat: "room", Thread: "thread", Message: post},
			Audience:     agentcontract.Audience{Kind: "exact", Instance: "source", ChannelID: "room", ChannelType: "P", Complete: true},
			Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC()}, Text: text,
		}
		if err := task.Seal(secret); err != nil {
			t.Fatal(err)
		}
		return session.AccessContext{Assignment: new(json.RawMessage(encode(task))), InvocationID: task.InvocationID,
			Subject: session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: task.Confirmation.ObservedAt}
	}
	var sid uuid.UUID
	post := func(path string, key uuid.UUID, raw []byte, signer string, want ...int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.server.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer key")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key.String())
		if signer != "" {
			if path == agentcontract.FileScriptAttemptPath(sid) {
				err = agentcontract.SignFileScriptAttemptRequest(req, signer, sid)
			} else {
				err = agentcontract.SignAssignmentRequest(req, signer)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		res, err := f.server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		data, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(want, res.StatusCode) {
			t.Fatalf("%s: got %d, want %v: %s", path, res.StatusCode, want, data)
		}
		return data
	}
	hash := func(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }
	const before, after = "#!/bin/sh\n# prepare\n", "#!/bin/sh\n# collect\n"
	const manifest = `{"files":[{"path":"skill-update/SKILL.md","previous_sha256":"","content":"fixture skill"}]}`
	bundle := hash(manifest)
	header := "#!/bin/sh\n# orpheus-skills-sha256=" + bundle + "\n"
	change := api.FileScripts{ExpectedBeforeRunSha256: hash(before), ExpectedAfterRunSha256: hash(after), BeforeRun: header + "# upgrade\n", AfterRun: header + "# export\n"}
	s.Profiles.SkillBundles = []config.SkillBundle{{
		Namespace: "mattermost/test", Profile: "default", Template: "codex",
		BeforeRunSHA256: hash(change.BeforeRun), AfterRunSHA256: hash(change.AfterRun), Manifest: manifest,
	}}
	s.Profiles.FileScriptUpdates = []config.FileScriptUpdate{{Connector: "mattermost", PreviousBeforeRunSHA256: hash(before), PreviousAfterRunSHA256: hash(after), BeforeRunSHA256: hash(change.BeforeRun), AfterRunSHA256: hash(change.AfterRun)}}
	const sessions = "/api/v1/sessions"
	initial := map[string]any{
		"namespace": "mattermost/test", "external_key": "source:channel:room:thread:thread", "allow_multiple_runs": true,
		"configuration": map[string]any{"agent": map[string]string{"profile": "default"}, "sandbox": map[string]any{"template": "codex", "services": []string{"kord"}}, "hooks": session.HooksInput{BeforeRun: new(before), AfterRun: new(after)}},
		"messages":      []session.TextMessage{{Text: "start"}}, "access_context": access(strings.Repeat("a", 26), "start"),
	}
	first := decodeHTTP[session.Acceptance](t, post(sessions, uuid.New(), encode(initial), secret, 202))
	sid = first.SessionID
	finishFileRun(t, s, first)
	f.secret, f.encode, f.access, f.post = secret, encode, access, post
	f.first, f.initial, f.hash = first, initial, hash
	f.before, f.bundle, f.change = before, bundle, change
	return f
}

func (f *refusalFixture) restart(t *testing.T) {
	t.Helper()
	f.server.Close()
	handler, err := Handler(f.store, t.Context())
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewServer(handler)
	t.Cleanup(f.server.Close)
}

func testSkillRefusal(t *testing.T, reason string, failCommit bool) {
	t.Helper()
	f := newRefusalFixture(t)
	ctx, s, server := t.Context(), f.store, f.server
	secret, encode, access, post := f.secret, f.encode, f.access, f.post
	first, initial, hash, sid := f.first, f.initial, f.hash, f.first.SessionID
	before, bundle, change := f.before, f.bundle, f.change
	const sessions = "/api/v1/sessions"
	path := sessions + "/" + sid.String()
	claimPath := agentcontract.FileScriptAttemptPath(sid)
	const question = "private follow-up"
	anchor := strings.Repeat("b", 26)
	grant := access(anchor, question)
	msg := signedScriptMessage(t, grant)
	msg.Text = question
	meta := decodeHTTP[map[string]any](t, msg.Metadata)
	base, ok := meta["revision"].(string)
	if !ok {
		t.Fatal("missing source revision")
	}
	revision := base + ":skills:" + bundle
	meta["revision"] = revision
	meta["input"] = map[string]string{"filename": "private-fixture.txt"}
	msg.Metadata = encode(meta)
	key := uuid.New()
	input := api.ModelRefusal{RequestKey: key, Anchor: anchor, Revision: revision, InputHash: hash(question), Versions: []api.RefusedVersion{{ID: anchor, EditAt: 123, Sha256: hash("edited")}}}
	run := map[string]any{"messages": []session.TextMessage{msg}, "access_context": grant, "file_scripts": change}
	body := encode(run)
	claim := api.FileScriptClaim{Anchor: anchor, TriggerPostIds: []string{anchor}, RequestSha256: hash(string(body)), RefusalInput: &input}
	rawClaim := encode(claim)
	if reason == "" {
		// The connector cannot supply Core's decision or omit the bundle digest.
		post(claimPath, key, rawClaim, "", 403)
		invalid, forged := claim, input
		invalid.RefusalInput = &forged
		forged.Reason = new("session_unavailable")
		post(claimPath, key, encode(invalid), secret, 403, 422)
		forged.Reason, forged.Revision = nil, base
		post(claimPath, key, encode(invalid), secret, 403, 422)

		// Sign and reserve the exact bytes so only the participant disagrees
		// with the sealed assignment when CreateRun checks the request.
		grant.Subject.ID = "different"
		run["access_context"] = grant
		body = encode(run)
		claim.RequestSha256 = hash(string(body))
		rawClaim = encode(claim)
	}
	reserved := reason != "file_script_attempt_conflict"
	if reserved {
		if !decodeHTTP[api.FileScriptDecision](t, post(claimPath, key, rawClaim, secret, 200)).Submit {
			t.Fatal("missing initial reservation")
		}
	}
	if _, err := s.Pool.Exec(ctx, "UPDATE sessions SET sandbox_state = 'deleted' WHERE id = $1", sid); err != nil {
		t.Fatal(err)
	}
	if reason == "" {
		post(path+"/runs", key, body, secret, 403, 422)
		view := decodeHTTP[api.Session](t, externalRequest(t, server, "GET", path, "", "", 200))
		if view.LastRunID != first.RunID || view.ModelRefusals == nil || len(*view.ModelRefusals) != 0 {
			t.Fatal("unconfirmed participant produced a run or a refusal")
		}
		return
	}
	endpoint, payload := claimPath, rawClaim
	if reserved {
		endpoint, payload = path+"/runs", body
	}
	if failCommit {
		// The INSERT succeeds. Only the transaction commit fails in this private schema.
		if _, err := s.Pool.Exec(ctx, `
   CREATE FUNCTION fail_skill_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
   BEGIN RAISE EXCEPTION 'fixture commit failure'; END; $$;
   CREATE CONSTRAINT TRIGGER fail_skill_receipt AFTER INSERT ON operations
   DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
   WHEN (NEW.kind = 'mattermost_model_refusal') EXECUTE FUNCTION fail_skill_receipt();`); err != nil {
			t.Fatal(err)
		}
		post(endpoint, key, payload, secret, 503)
	} else {
		problem := decodeHTTP[api.ErrorResponse](t, post(endpoint, key, payload, secret, 409))
		if problem.Error.Code != reason {
			t.Fatalf("got %q, want %q", problem.Error.Code, reason)
		}
	}
	// Rebuild Core's HTTP handler and read the journal before any retry.
	f.restart(t)
	server = f.server
	get := func(url string) []byte {
		t.Helper()
		raw := externalRequest(t, server, "GET", url, "", "", 200)
		for _, private := range []string{question, "private-fixture.txt", claim.RequestSha256, "fixture skill"} {
			if bytes.Contains(raw, []byte(private)) {
				t.Fatal("private input leaked into session history")
			}
		}
		return raw
	}
	view := decodeHTTP[api.Session](t, get(path))
	if view.LastRunID != first.RunID || view.FileScriptBeforeRunSha256 == nil || *view.FileScriptBeforeRunSha256 != hash(before) || view.ModelRefusals == nil {
		t.Fatal("lost journal or changed run or hooks")
	}
	if failCommit {
		if len(*view.ModelRefusals) != 0 {
			t.Fatal("uncommitted refusal in history")
		}
		return
	}
	want := input
	want.Reason = new(reason)
	check := func(v api.Session) {
		t.Helper()
		if v.ID != sid || v.LastRunID != first.RunID || v.ModelRefusals == nil || !reflect.DeepEqual(*v.ModelRefusals, []api.ModelRefusal{want}) {
			t.Fatalf("expected one exact %s receipt", reason)
		}
		if !reserved && v.FileScriptAttempts != nil && len(*v.FileScriptAttempts) != 0 {
			t.Fatal("failed claim created a reservation")
		}
		if reserved && (v.FileScriptAttempts == nil || len(*v.FileScriptAttempts) != 1 || (*v.FileScriptAttempts)[0].Status != "failed" || (*v.FileScriptAttempts)[0].RequestKey != key) {
			t.Fatal("missing failed reservation")
		}
	}
	check(view)
	// A retry must neither grant permission nor overwrite the original reason.
	retry := post(claimPath, key, rawClaim, secret, 200, 409)
	if decodeHTTP[api.FileScriptDecision](t, retry).Submit {
		t.Fatal("refused claim reopened")
	}
	if reserved {
		post(path+"/runs", key, body, secret, 409)
	}
	// A new session, assignment and request key still refer to the same post version.
	initial["messages"], initial["access_context"] = []session.TextMessage{msg}, access(anchor, question)
	replay := decodeHTTP[api.ErrorResponse](t, post(sessions, uuid.New(), encode(initial), secret, 409))
	if replay.Error.Code != "model_refusal_conflict" && replay.Error.Code != "file_script_attempt_conflict" {
		t.Fatalf("replacement blocked for an unrelated reason: %s", replay.Error.Code)
	}
	page := decodeHTTP[api.SessionPage](t, get(sessions+"?namespace=mattermost%2Ftest"))
	if len(page.Items) != 1 {
		t.Fatal("unexpected session after replay")
	}
	check(page.Items[0])
	var exact bool
	err := s.Pool.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(status='failed' AND parameters=$2::jsonb AND result IS NULL)
 FROM operations WHERE session_id=$1 AND kind='mattermost_model_refusal'`, sid, string(encode(want))).Scan(&exact)
	if err != nil || !exact {
		t.Fatal("duplicate or overexposed refusal in journal", err)
	}

	// A new signed edit must still be admitted after the original sandbox is gone.
	msg.Text = "corrected follow-up"
	meta["versions"] = []session.RefusedVersion{{ID: anchor, EditAt: 124, SHA256: hash("corrected")}}
	msg.Metadata = encode(meta)
	edit := access(anchor, msg.Text)
	if edit.InvocationID != grant.InvocationID {
		t.Fatal("a post edit changed the invocation ID")
	}
	initial["messages"], initial["access_context"] = []session.TextMessage{msg}, edit
	corrected := decodeHTTP[session.Acceptance](t, post(sessions, uuid.New(), encode(initial), secret, 202))
	if corrected.SessionID == sid || corrected.RunID == uuid.Nil {
		t.Fatal("edit missing in replacement session")
	}
}
