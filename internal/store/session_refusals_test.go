package store

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestSessionRefusalIdentity(t *testing.T) {
	for _, agent := range []string{"devkord", "mark", "counsel", "finance", "cxassist"} {
		t.Run(agent, func(t *testing.T) { testSessionRefusalIdentity(t, agent) })
	}
}

func testSessionRefusalIdentity(t *testing.T, agent string) {
	now := time.Now().UTC()
	a, input := modelFixture()
	record := *a.policySession
	record.Configuration.Public.Agent.Profile = *a.ModelProfile
	actor := agentcontract.Principal{Namespace: "users", ID: "author", PrincipalID: "123"}
	task := agentcontract.Assignment{
		Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: agent, ContinuousRun: true, Author: actor, Readers: []agentcontract.Principal{actor},
		Delivery: agentcontract.Route{Connector: "mattermost", Source: "source", Chat: "room", Thread: "thread", Message: input.match.TriggerIds[0]},
		Audience: agentcontract.Audience{Kind: "exact", Instance: "source", ChannelID: "room", ChannelType: "P", Complete: true},
		Text:     "first\n\nsecond", Attachments: []agentcontract.Attachment{{ID: "attachment", Name: "document.txt"}},
		Confirmation: agentcontract.Confirmation{ObservedAt: now},
	}
	seal := func(task agentcontract.Assignment) *json.RawMessage {
		t.Helper()
		if err := task.Seal(strings.Repeat("x", 40)); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(task)
		if err != nil {
			t.Fatal(err)
		}
		return new(json.RawMessage(raw))
	}
	state := servicecredentials.State{RetainedAssignment: true, Context: session.AccessContext{
		Assignment: seal(task), InvocationID: task.InvocationID, Subject: session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID},
		ScopeContext: session.AccessScopeContext{}, ContextObservedAt: now, AllowedInputSubjects: []session.AccessSubject{},
	}, Entries: map[string]servicecredentials.Entry{
		"kord": {Config: servicecredentials.Config{Protocol: agentcontract.Version}, Grant: servicecredentials.Grant{
			ScopeKey: "private-scope", ContinuousRun: true, AccessToken: "credential", ExpiresAt: now.Add(4 * time.Minute), RunExpiresAt: now.Add(19 * time.Minute),
		}},
	}}
	a.AccessContext = &state.Context
	a.signedSessionInput = true
	last := uuid.New()
	original, err := input.sessionReceipt(record, a, state, last, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"author", "credential", "first", "second", "document.txt", "attachment", "private-scope", "users", "cccccccccccccccccccccccccc"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("private material in receipt")
		}
	}
	stored, err := decodeSessionRefusal(raw, nil)
	if err != nil || !stored.ExpiresAt.Equal(now.Add(4*time.Minute)) {
		t.Fatal("original expiry", err)
	}
	ref := session.SessionRefusalRef{SessionID: a.SessionID, RequestKey: a.Key}
	replacement := a
	replacement.Key, replacement.SessionID, replacement.ModelProfile = uuid.New(), uuid.Nil, nil
	replacement.Create = &session.CreateSession{SessionRefusal: &ref, Namespace: record.Namespace, ExternalKey: record.ExternalKey, AllowMultipleRuns: true}
	fresh := state
	fresh.Context.AllowedInputSubjects = nil
	fresh.Entries = maps.Clone(state.Entries)
	renewed := fresh.Entries["kord"]
	renewed.Grant.ExpiresAt = now.Add(5 * time.Minute)
	fresh.Entries["kord"] = renewed
	replacement.AccessContext = &fresh.Context
	next, err := input.sessionReceipt(record, replacement, fresh, last, now.Add(time.Minute))
	if err != nil || !stored.permits(next, ref, now) {
		t.Fatal("refusal did not match fresh authorization", err)
	}
	t.Run("additional_authors", func(t *testing.T) {
		subject := fresh.Context.Subject
		another := session.AccessSubject{Namespace: subject.Namespace, ID: "another"}
		withAuthors := func(authors []session.AccessSubject) storedSessionRefusal {
			t.Helper()
			checked, attempt := fresh, replacement
			checked.Context.AllowedInputSubjects = authors
			attempt.AccessContext = &checked.Context
			receipt, err := input.sessionReceipt(record, attempt, checked, last, now)
			if err != nil {
				t.Fatal(err)
			}
			return receipt
		}
		empty, absent := withAuthors([]session.AccessSubject{}), withAuthors(nil)
		one, different := withAuthors([]session.AccessSubject{subject}), withAuthors([]session.AccessSubject{another})
		if !stored.permits(empty, ref, now) || !stored.permits(absent, ref, now) ||
			stored.permits(one, ref, now) || stored.permits(different, ref, now) {
			t.Fatal("only empty and absent grant the same zero additional authors")
		}
		bound := one
		bound.RequestKey = ref.RequestKey
		if !bound.permits(one, ref, now) || bound.permits(different, ref, now) || bound.permits(empty, ref, now) || bound.permits(absent, ref, now) {
			t.Fatal("nonempty list must match every additional author")
		}
	})
	used, err := decodeSessionRefusal(raw, json.RawMessage(`{"consumed":true}`))
	if err != nil || used.permits(next, ref, now) || stored.permits(next, ref, stored.ExpiresAt) {
		t.Fatal("consumed or expired refusal was reusable")
	}
	for _, outcome := range []string{"null", "{}", "false", `{"consumed":false}`} {
		if _, err := decodeSessionRefusal(raw, json.RawMessage(outcome)); err == nil {
			t.Fatal("ambiguous outcome accepted")
		}
	}
	for name, change := range map[string]func(*storedSessionRefusal){
		"input":                func(r *storedSessionRefusal) { r.InputHash = strings.Repeat("0", 64) },
		"author_or_attachment": func(r *storedSessionRefusal) { r.AssignmentDigest = strings.Repeat("1", 64) },
		"scope":                func(r *storedSessionRefusal) { r.ScopeDigest = strings.Repeat("2", 64) },
		"revision":             func(r *storedSessionRefusal) { r.Revision += "x" },
		"anchor":               func(r *storedSessionRefusal) { r.Anchor = r.Versions[1].ID },
		"subset":               func(r *storedSessionRefusal) { r.Versions = r.Versions[:1] },
		"order":                func(r *storedSessionRefusal) { slices.Reverse(r.Versions) },
		"version":              func(r *storedSessionRefusal) { r.Versions[1].EditAt++ },
		"invocation":           func(r *storedSessionRefusal) { r.InvocationID = uuid.New() },
		"previous":             func(r *storedSessionRefusal) { r.Predecessor = uuid.New() },
		"observation":          func(r *storedSessionRefusal) { r.ObservedAt = r.ObservedAt.Add(time.Nanosecond) },
		"old_key":              func(r *storedSessionRefusal) { r.RequestKey = ref.RequestKey },
	} {
		changed := next
		changed.Versions = slices.Clone(next.Versions)
		change(&changed)
		if stored.permits(changed, ref, now) {
			t.Errorf("changed %s accepted", name)
		}
	}
	for name, mutate := range map[string]func(*Admission, *servicecredentials.State, *agentcontract.Assignment){
		"unsigned": func(a *Admission, _ *servicecredentials.State, _ *agentcontract.Assignment) {
			a.RetainAssignment = false
		},
		"different_text": func(a *Admission, _ *servicecredentials.State, _ *agentcontract.Assignment) {
			a.signedSessionInput = false
		},
		"skills": func(a *Admission, _ *servicecredentials.State, _ *agentcontract.Assignment) {
			a.FileScripts = &session.FileScripts{}
		},
		"steer": func(a *Admission, _ *servicecredentials.State, _ *agentcontract.Assignment) { a.RunID = uuid.New() },
		"not_retained": func(_ *Admission, s *servicecredentials.State, _ *agentcontract.Assignment) {
			s.RetainedAssignment = false
		},
		"expired": func(_ *Admission, s *servicecredentials.State, _ *agentcontract.Assignment) {
			e := s.Entries["kord"]
			e.Grant.ExpiresAt = now
			s.Entries["kord"] = e
		},
		"not_continuous": func(_ *Admission, s *servicecredentials.State, _ *agentcontract.Assignment) {
			e := s.Entries["kord"]
			e.Grant.ContinuousRun = false
			s.Entries["kord"] = e
		},
		"changed_scope": func(_ *Admission, s *servicecredentials.State, _ *agentcontract.Assignment) {
			e := s.Entries["kord"]
			e.Grant.ScopeKey = "other"
			s.Entries["kord"] = e
		},
		"more_authors": func(_ *Admission, s *servicecredentials.State, _ *agentcontract.Assignment) {
			s.Context.AllowedInputSubjects = []session.AccessSubject{s.Context.Subject}
		},
		"changed_context": func(_ *Admission, s *servicecredentials.State, _ *agentcontract.Assignment) {
			s.Context.ScopeContext = session.AccessScopeContext{"scope": json.RawMessage("1")}
		},
		"changed_thread": func(_ *Admission, _ *servicecredentials.State, x *agentcontract.Assignment) {
			x.Delivery.Thread = "elsewhere"
		},
		"changed_author": func(_ *Admission, s *servicecredentials.State, x *agentcontract.Assignment) {
			s.Context.Subject.ID = "different"
			x.Author.ID = "different"
			x.Readers = []agentcontract.Principal{x.Author}
		},
		"missing_file": func(_ *Admission, _ *servicecredentials.State, x *agentcontract.Assignment) { x.Attachments = nil },
	} {
		state, attempt, assignment := fresh, replacement, task
		state.Entries = maps.Clone(fresh.Entries)
		mutate(&attempt, &state, &assignment)
		state.Context.Assignment = seal(assignment)
		attempt.AccessContext = &state.Context
		changed, err := input.sessionReceipt(record, attempt, state, last, now)
		if err == nil && stored.permits(changed, ref, now) {
			t.Errorf("%s reused a refusal", name)
		}
	}
}
