package store

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// Synthetic conversation.Envelope serialized by the Mattermost Go receiver.
// Context comes first and the trigger versions are in reverse order.
const modelEnvelope = `{
  "schema": 1,
  "source": "source",
  "workflow": "test",
  "revision": "mark-shared-d659dd5bf87a9ccc-mattermost-public:9c96d108040d6bbad9e06ed69f350cc3c3fce0730c649260852ab302d399747c",
  "channel": "room",
  "root": "thread",
  "anchor": "aaaaaaaaaaaaaaaaaaaaaaaaaa",
  "window_end": 0,
  "submission_kind": "initial",
  "trigger_post_ids": ["aaaaaaaaaaaaaaaaaaaaaaaaaa","bbbbbbbbbbbbbbbbbbbbbbbbbb"],
  "context_post_ids": ["cccccccccccccccccccccccccc"],
  "versions": [
    {"id":"cccccccccccccccccccccccccc","edit_at":0,"sha256":"7af637ea348ea522d51d3628ce28ab1593ff5914526aceaba3a6e06c16818a4a"},
    {"id":"bbbbbbbbbbbbbbbbbbbbbbbbbb","edit_at":123,"sha256":"fcd9199381b79c5724e4f2a3530bab7d251e36b7bd6fa2591e267eb7121655ff"},
    {"id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","edit_at":0,"sha256":"2245a3e0a3af949cc1e18fd60050d25ae7bd1bbf1fa6e9c64693c45703babaaa"}
  ],
  "input": {"bot_id":"","schema":0,"source_id":"","channel_id":"","root_id":"","anchor_post_id":"","files":null,"limits":{"max_per_post":0,"max_file_bytes":0,"max_image_bytes":0,"max_batch_bytes":0,"max_output_files":0,"max_output_bytes":0}},
  "render": {"version":2,"max_chars":12000,"commentary":false}
}`

func modelFixture() (Admission, *scriptInput) {
	key := "mm:v1:source:thread:aaaaaaaaaaaaaaaaaaaaaaaaaa"
	messages := []session.TextMessage{{Text: "first"}, {Text: "second", ExternalKey: &key, Metadata: json.RawMessage(modelEnvelope)}}
	match := db.MatchingFileScriptAttemptsParams{Namespace: "mattermost/test", ExternalKey: "source:channel:room:thread:thread", TriggerIds: []string{"aaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbb"}}
	a := Admission{Messages: messages, Key: uuid.New(), SessionID: uuid.New(), modelInputHash: modelInputHash(messages),
		ModelProfile: new("demo--removed"), RetainAssignment: true,
		policySession: &SessionRecord{Namespace: &match.Namespace, ExternalKey: &match.ExternalKey}}
	return a, &scriptInput{match: match}
}

func TestModelRefusalReceipt(t *testing.T) {
	a, input := modelFixture()
	a.Messages[0].Text = "masked"
	r, err := a.modelReceipt(input.match)
	if err != nil {
		t.Fatal(err)
	}
	if r.RequestKey != a.Key || r.Anchor != input.match.TriggerIds[0] || r.Revision != "mark-shared-d659dd5bf87a9ccc-mattermost-public:9c96d108040d6bbad9e06ed69f350cc3c3fce0730c649260852ab302d399747c" ||
		r.InputHash != fmt.Sprintf("%x", sha256.Sum256([]byte("firstsecond"))) || len(r.Versions) != 2 ||
		r.Versions[0] != (session.RefusedVersion{ID: r.Anchor, SHA256: "2245a3e0a3af949cc1e18fd60050d25ae7bd1bbf1fa6e9c64693c45703babaaa"}) ||
		r.Versions[1] != (session.RefusedVersion{ID: input.match.TriggerIds[1], EditAt: 123, SHA256: "fcd9199381b79c5724e4f2a3530bab7d251e36b7bd6fa2591e267eb7121655ff"}) {
		t.Fatalf("unexpected receipt: %+v", r)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeModelRefusal(json.RawMessage(strings.Replace(string(raw), r.Revision, "private text", 1))); err == nil {
		t.Fatal("returned untrusted text from stored revision")
	}
	for _, excluded := range []string{"first", "second", "masked", "files", "cccccccccccccccccccccccccc", "7af637ea348ea522d51d3628ce28ab1593ff5914526aceaba3a6e06c16818a4a"} {
		if strings.Contains(string(raw), excluded) {
			t.Fatalf("receipt leaked %q", excluded)
		}
	}
}

func TestModelRefusalRevision(t *testing.T) {
	a, input := modelFixture()
	base, err := a.modelReceipt(input.match)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("ab", 32)
	suffix := ":skills:" + digest
	bundled := base.Revision + suffix
	for _, tc := range []struct {
		name, revision string
		valid          bool
	}{
		{"original", base.Revision, true},
		{"with bundle", bundled, true},
		{"longest token with bundle", strings.Repeat("x", 128) + ":" + digest + suffix, true},
		{"oversized token", strings.Repeat("x", 129) + ":" + digest + suffix, false},
		{"free text token", "private text:" + digest + suffix, false},
		{"missing workflow hash", "workflow" + suffix, false},
		{"short workflow hash", "workflow:" + digest[1:] + suffix, false},
		{"wrong marker", base.Revision + ":skill:" + digest, false},
		{"missing bundle hash", base.Revision + ":skills:", false},
		{"short bundle hash", bundled[:len(bundled)-1], false},
		{"long bundle hash", bundled + "0", false},
		{"uppercase hash", base.Revision + ":skills:" + strings.ToUpper(digest), false},
		{"non-hex hash", base.Revision + ":skills:g" + digest[1:], false},
		{"second bundle", bundled + suffix, false},
		{"trailing text", bundled + ":private", false},
		{"trailing newline", bundled + "\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, input := modelFixture()
			a.Messages[1].Metadata = json.RawMessage(strings.Replace(modelEnvelope, fmt.Sprintf("%q", base.Revision), fmt.Sprintf("%q", tc.revision), 1))
			want := base
			want.RequestKey, want.Revision = a.Key, tc.revision
			got, err := a.modelReceipt(input.match)
			if (err == nil) != tc.valid || tc.valid && !reflect.DeepEqual(got, want) {
				t.Errorf("modelReceipt returned %v, want valid=%t and unchanged receipt", err, tc.valid)
			}
			if err != nil {
				// Exercise stored data independently even when admission rejects it.
				got = want
			}
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			read, err := decodeModelRefusal(raw)
			if (err == nil) != tc.valid || tc.valid && !reflect.DeepEqual(read, want) {
				t.Errorf("decodeModelRefusal returned %v, want valid=%t and unchanged receipt", err, tc.valid)
			}
		})
	}
}

func TestModelRefusalInvalidMetadata(t *testing.T) {
	for name, replace := range map[string][2]string{
		"missing edit time":     {`"edit_at":123,`, ""},
		"negative edit time":    {`"edit_at":123`, `"edit_at":-1`},
		"invalid digest":        {"2245a3e0a3af949cc1e18fd60050d25ae7bd1bbf1fa6e9c64693c45703babaaa", "secret"},
		"missing trigger":       {"bbbbbbbbbbbbbbbbbbbbbbbbbb", "dddddddddddddddddddddddddd"},
		"duplicate trigger":     {"bbbbbbbbbbbbbbbbbbbbbbbbbb", "aaaaaaaaaaaaaaaaaaaaaaaaaa"},
		"bad post ID":           {"bbbbbbbbbbbbbbbbbbbbbbbbbb", "post text"},
		"foreign route":         {`"room"`, `"elsewhere"`},
		"free text":             {"mark-shared-d659dd5bf87a9ccc-mattermost-public:9c96d108040d6bbad9e06ed69f350cc3c3fce0730c649260852ab302d399747c", "sensitive text"},
		"free text with digest": {"mark-shared-d659dd5bf87a9ccc-mattermost-public", "sensitive text"},
		"no digest":             {"mark-shared-d659dd5bf87a9ccc-mattermost-public:9c96d108040d6bbad9e06ed69f350cc3c3fce0730c649260852ab302d399747c", "missing"},
		"truncated digest":      {"9c96d108040d6bbad9e06ed69f350cc3c3fce0730c649260852ab302d399747c", "123"},
	} {
		t.Run(name, func(t *testing.T) {
			a, input := modelFixture()
			a.Messages[1].Metadata = json.RawMessage(strings.Replace(modelEnvelope, replace[0], replace[1], 1))
			if _, err := a.modelReceipt(input.match); err == nil || incompatibleModel(err) {
				t.Fatalf("unverified receipt: %v", err)
			}
		})
	}
}

func TestModelRefusalReplay(t *testing.T) {
	a, input := modelFixture()
	receipt, err := a.modelReceipt(input.match)
	if err != nil {
		t.Fatal(err)
	}
	prior, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	check := func(wantConflict bool) {
		t.Helper()
		err := input.reconcileModelRefusals(a, []json.RawMessage{prior})
		if !wantConflict && err == nil {
			return
		}
		if problem, ok := errors.AsType[*session.APIError](err); wantConflict && ok && problem.Status == 409 && problem.Problem.Code == "model_refusal_conflict" {
			return
		}
		t.Fatalf("want conflict %v, got %v", wantConflict, err)
	}
	check(true)
	a.Key, a.SessionID, a.ModelProfile = uuid.New(), uuid.New(), nil
	// Adding or rolling back a bundle does not make the refused posts new.
	bundled := receipt.Revision + ":skills:" + strings.Repeat("ab", 32)
	a.Messages[1].Metadata = json.RawMessage(strings.Replace(modelEnvelope, receipt.Revision, bundled, 1))
	check(true)
	original := prior
	prior = json.RawMessage(strings.Replace(string(prior), receipt.Revision, bundled, 1))
	a.Messages[1].Metadata = json.RawMessage(modelEnvelope)
	check(true)
	prior = original
	a.Messages[1].Metadata = json.RawMessage(strings.Replace(modelEnvelope, "mark-shared-d659dd5bf87a9ccc-mattermost-public", "1", 1))
	check(true)
	// Editing only one post still leaves another refused version in the batch.
	a.Messages[1].Metadata = json.RawMessage(strings.Replace(modelEnvelope, `"edit_at":123`, `"edit_at":124`, 1))
	check(true)
	// Same request key as the refusal, now only a changed post and a new one.
	a.Key = receipt.RequestKey
	edited := strings.Replace(modelEnvelope, receipt.Versions[0].SHA256, receipt.Versions[1].SHA256, 1)
	const fresh = "dddddddddddddddddddddddddd"
	a.Messages[1].Metadata = json.RawMessage(strings.ReplaceAll(edited, receipt.Versions[1].ID, fresh))
	// A signed route still referring to the original post is inconsistent.
	check(true)
	input.match.TriggerIds[1] = fresh
	check(false)
	// A changed edit timestamp is itself a new version, even with the same hash.
	edited = strings.Replace(modelEnvelope, `"edit_at":123`, `"edit_at":124`, 1)
	edited = strings.Replace(edited, `"edit_at":0,"sha256":"`+receipt.Versions[0].SHA256, `"edit_at":1,"sha256":"`+receipt.Versions[0].SHA256, 1)
	a.Messages[1].Metadata = json.RawMessage(edited)
	input.match.TriggerIds[1] = receipt.Versions[1].ID
	check(false)
}

func TestModelRefusalScope(t *testing.T) {
	a, _ := modelFixture()
	if !a.modelRefusalCandidate() || !incompatibleModel(session.Problem(422, "incompatible_model_profile", "fixture")) ||
		incompatibleModel(session.Problem(503, "incompatible_model_profile", "fixture")) || incompatibleModel(session.Problem(422, "validation_error", "fixture")) {
		t.Fatal("wrong journal eligibility")
	}
	for name, change := range map[string]func(*Admission){
		"unsigned": func(a *Admission) { a.RetainAssignment = false },
		"steer":    func(a *Admission) { a.RunID = uuid.New() },
		"create":   func(a *Admission) { a.Create = &session.CreateSession{} },
		"default":  func(a *Admission) { a.ModelProfile = nil },
		"telegram": func(a *Admission) { a.policySession.Namespace = new("telegram/test") },
	} {
		t.Run(name, func(t *testing.T) {
			a, _ := modelFixture()
			change(&a)
			if a.modelRefusalCandidate() {
				t.Fatal("unexpected refusal candidate")
			}
		})
	}
}
