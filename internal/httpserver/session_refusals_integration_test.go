//go:build integration

package httpserver

import (
	"bytes"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/api"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestMattermostSessionRefusal(t *testing.T) {
	for _, scenario := range []string{"commit_failure", "redemption_rollback", "restart", "independent", "expired", "unavailable", "deleting"} {
		t.Run(scenario, func(t *testing.T) { testSessionRefusal(t, scenario) })
	}
}

func testSessionRefusal(t *testing.T, scenario string) {
	t.Helper()
	f := newRefusalFixture(t)
	ctx, s := t.Context(), f.store
	const sessions = "/api/v1/sessions"
	const question = "private follow-up"
	sid := f.first.SessionID
	path := sessions + "/" + sid.String()
	anchor, second := strings.Repeat("b", 26), strings.Repeat("c", 26)
	grant := f.access(anchor, question)
	task, err := agentcontract.Decode(*grant.Assignment)
	if err != nil {
		t.Fatal(err)
	}
	if scenario == "expired" {
		task.Confirmation.ObservedAt = task.Confirmation.ObservedAt.Add(-time.Minute)
		grant.ContextObservedAt = task.Confirmation.ObservedAt
	}
	task.Attachments = []agentcontract.Attachment{{ID: "document", Name: "private-fixture.txt"}}
	if err := task.Seal(f.secret); err != nil {
		t.Fatal(err)
	}
	grant.Assignment = new(json.RawMessage(f.encode(task)))
	msg := signedScriptMessage(t, grant)
	msg.Text = question
	meta := decodeHTTP[map[string]any](t, msg.Metadata)
	meta["trigger_post_ids"] = []string{anchor, second}
	meta["versions"] = []session.RefusedVersion{{ID: anchor, EditAt: 123, SHA256: f.hash("edited")}, {ID: second, SHA256: f.hash("second")}}
	msg.Metadata = f.encode(meta)
	run := map[string]any{"messages": []session.TextMessage{msg}, "access_context": grant}
	key := uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := s.Pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	state := "deleted"
	if scenario == "unavailable" || scenario == "deleting" {
		state = scenario
	}
	exec("UPDATE sessions SET sandbox_state=$2 WHERE id=$1", sid, state)
	check := func(count int, consumed bool, sessionsCount int) {
		t.Helper()
		page := decodeHTTP[api.SessionPage](t, externalRequest(t, f.server, "GET", sessions+"?namespace=mattermost%2Ftest", "", "", 200))
		if len(page.Items) != sessionsCount {
			t.Fatalf("expected %d sessions, got %d", sessionsCount, len(page.Items))
		}
		view := decodeHTTP[api.Session](t, externalRequest(t, f.server, "GET", path, "", "", 200))
		if view.LastRunID != f.first.RunID || view.SessionRefusals == nil || len(*view.SessionRefusals) != count ||
			view.ModelRefusals == nil || len(*view.ModelRefusals) != 0 || view.FileScriptAttempts == nil || len(*view.FileScriptAttempts) != 0 {
			t.Fatal("wrong run, refusal or file reservation")
		}
		if count == 0 {
			return
		}
		r := (*view.SessionRefusals)[0]
		if r.Consumed != consumed || r.RequestKey != key || r.InvocationID != grant.InvocationID || r.Predecessor != f.first.RunID ||
			!r.ObservedAt.Equal(grant.ContextObservedAt) || !r.ExpiresAt.After(r.ObservedAt) || r.AssignmentDigest != task.Confirmation.Digest ||
			r.InputHash != f.hash(question) || r.Anchor != anchor || len(r.Versions) != 2 || r.Versions[0].ID != anchor || r.Versions[1].ID != second {
			t.Fatal("wrong session refusal")
		}
		var raw []byte
		if err := s.Pool.QueryRow(ctx, `SELECT parameters FROM operations WHERE kind='mattermost_session_refusal' AND session_id=$1`, sid).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		for _, value := range []string{question, "private-fixture.txt", "document", task.Confirmation.Receipt, f.secret, "fixed", "access_token", "scope_context", "readers", "attachments"} {
			if bytes.Contains(raw, []byte(value)) {
				t.Fatal("sensitive input in refusal")
			}
		}
	}
	code := func(want string, data []byte) {
		t.Helper()
		if got := decodeHTTP[api.ErrorResponse](t, data).Error.Code; got != want {
			t.Fatalf("expected %s, got %s", want, got)
		}
	}
	// A forged request is never evidence of a refusal. A deferred failure
	// exercises the commit boundary after the actual operation write.
	f.post(path+"/runs", key, f.encode(run), strings.Repeat("z", 40), 403)
	check(0, false, 1)
	if scenario == "commit_failure" || scenario == "redemption_rollback" {
		event := "INSERT"
		if scenario == "redemption_rollback" {
			event = "UPDATE"
		}
		exec(`CREATE FUNCTION fail_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'fixture commit failure'; END; $$;
        CREATE CONSTRAINT TRIGGER fail_receipt AFTER ` + event + ` ON operations
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        WHEN (NEW.kind='mattermost_session_refusal') EXECUTE FUNCTION fail_receipt();`)
	}
	if scenario == "commit_failure" {
		f.post(path+"/runs", key, f.encode(run), f.secret, 503)
		f.restart(t)
		check(0, false, 1)
		return
	}
	code("session_unavailable", f.post(path+"/runs", key, f.encode(run), f.secret, 409))
	f.restart(t)
	check(1, false, 1)
	ref := api.SessionRefusalRef{SessionID: sid, RequestKey: key}
	next := maps.Clone(f.initial)
	next["messages"], next["access_context"] = run["messages"], grant
	conflict := func(body map[string]any) {
		t.Helper()
		code("session_refusal_conflict", f.post(sessions, uuid.New(), f.encode(body), f.secret, 409))
	}
	conflict(next) // no reference, new key
	other := maps.Clone(f.initial)
	newGrant := f.access(second, "new batch")
	newMessage := signedScriptMessage(t, newGrant)
	newMessage.Text = "new batch"
	other["messages"], other["access_context"] = []session.TextMessage{newMessage}, newGrant
	conflict(other) // new invocation and anchor, overlaps the second post only
	next["session_refusal"] = ref
	if scenario == "independent" {
		fresh := f.access(strings.Repeat("d", 26), "task")
		other["messages"], other["access_context"] = []session.TextMessage{signedScriptMessage(t, fresh)}, fresh
		f.post(sessions, uuid.New(), f.encode(other), f.secret, 202)
		conflict(next) // source is no longer the latest session
		check(1, false, 2)
		return
	}
	if scenario == "expired" {
		exec(`UPDATE operations SET parameters=jsonb_set(parameters,'{expires_at}',to_jsonb(now()-interval '1 second')) WHERE kind='mattermost_session_refusal'`)
		conflict(next)
		return
	}
	altered := maps.Clone(next)
	altered["session_refusal"] = api.SessionRefusalRef{SessionID: sid, RequestKey: uuid.New()}
	conflict(altered)
	altered["session_refusal"] = ref
	edited := msg
	edited.Metadata = bytes.ReplaceAll(msg.Metadata, []byte(f.hash("edited")), []byte(f.hash("changed")))
	altered["messages"] = []session.TextMessage{edited}
	conflict(altered)
	altered["messages"] = next["messages"]
	altered["access_context"] = f.access(anchor, question)
	conflict(altered) // new signed observation without the original file
	check(1, false, 1)
	replacementKey := uuid.New()
	body := f.encode(next)
	if scenario == "redemption_rollback" {
		f.post(sessions, replacementKey, body, f.secret, 503)
		f.restart(t)
		check(1, false, 1)
		exec("DROP TRIGGER fail_receipt ON operations")
	}
	accepted := decodeHTTP[session.Acceptance](t, f.post(sessions, replacementKey, body, f.secret, 202))
	if accepted.SessionID == sid || accepted.RunID == uuid.Nil {
		t.Fatal("missing replacement")
	}
	f.restart(t)
	replay := decodeHTTP[session.Acceptance](t, f.post(sessions, replacementKey, body, f.secret, 202))
	if replay.SessionID != accepted.SessionID || replay.RunID != accepted.RunID {
		t.Fatal("lost response created another run")
	}
	conflict(next)
	delete(next, "session_refusal")
	code("idempotency_conflict", f.post(sessions, replacementKey, f.encode(next), f.secret, 409))
	conflict(next)
	check(1, true, 2)
}
