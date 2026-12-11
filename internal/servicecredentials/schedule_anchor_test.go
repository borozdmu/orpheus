package servicecredentials

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/agentcontract"
)

func TestScheduleAnchorExactBinding(t *testing.T) {
	b := bindingFixture()
	policy := agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelType: "telegram-private", ChannelID: "10", Complete: true}
	e := scheduleAnchorEntry{ScheduleKeyID: b.KeyID, Connector: "telegram", Source: "owner", Agent: "mark", PolicyInstance: "telegram", PolicyChannelType: "telegram-private", PolicyChannelID: "10", WorkspaceID: b.WorkspaceID, InstanceID: b.InstanceID, GenerationID: b.GenerationID, PolicyAgent: b.PolicyAgent, DeploymentID: b.DeploymentID, OperatorBindingID: b.OperatorBindingID}
	a := scheduleAnchor{Version: 1, Bindings: []scheduleAnchorEntry{e}}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if !matchScheduleAnchor(raw, "telegram", "owner", "mark", policy, b) {
		t.Fatal("exact binding rejected")
	}
	for _, x := range []struct {
		connector, source, agent string
		binding                  ScheduleBinding
	}{
		{"mattermost", "owner", "mark", b}, {"telegram", "other", "mark", b}, {"telegram", "owner", "other", b},
	} {
		if matchScheduleAnchor(raw, x.connector, x.source, x.agent, policy, x.binding) {
			t.Fatal("wrong selector accepted")
		}
	}
	changed := b
	changed.GenerationID = "11111111-1111-4111-8111-111111111111"
	if matchScheduleAnchor(raw, "telegram", "owner", "mark", policy, changed) {
		t.Fatal("changed generation accepted")
	}
	other := b
	other.WorkspaceID = "11111111-1111-4111-8111-111111111111"
	other.InstanceID = "22222222-2222-4222-8222-222222222222"
	other.GenerationID = "33333333-3333-4333-8333-333333333333"
	other.OperatorBindingID = "44444444-4444-4444-8444-444444444444"
	second := e
	second.ScheduleKeyID = "other-key"
	other.KeyID = second.ScheduleKeyID
	second.PolicyChannelID = "20"
	otherPolicy := policy
	otherPolicy.ChannelID = "20"
	second.WorkspaceID, second.InstanceID, second.GenerationID, second.OperatorBindingID = other.WorkspaceID, other.InstanceID, other.GenerationID, other.OperatorBindingID
	a.Bindings = append(a.Bindings, second)
	raw, err = json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if !matchScheduleAnchor(raw, "telegram", "owner", "mark", policy, b) || !matchScheduleAnchor(raw, "telegram", "owner", "mark", otherPolicy, other) {
		t.Fatal("shared deployment denied")
	}
	cross := b
	cross.WorkspaceID = other.WorkspaceID
	if matchScheduleAnchor(raw, "telegram", "owner", "mark", policy, cross) {
		t.Fatal("cross-workspace tuple accepted")
	}
	a.Bindings = append(a.Bindings, e)
	raw, err = json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if matchScheduleAnchor(raw, "telegram", "owner", "mark", policy, b) {
		t.Fatal("duplicate anchor accepted")
	}
}

func TestScheduleAnchorInstanceHasOneActiveGeneration(t *testing.T) {
	b := bindingFixture()
	first := scheduleAnchorEntry{Connector: "telegram", Source: "owner", Agent: "mark", PolicyInstance: "telegram", PolicyChannelType: "telegram-private", PolicyChannelID: "10", ScheduleKeyID: b.KeyID, WorkspaceID: b.WorkspaceID, InstanceID: b.InstanceID, GenerationID: b.GenerationID, PolicyAgent: b.PolicyAgent, DeploymentID: b.DeploymentID, OperatorBindingID: b.OperatorBindingID}
	second := first
	second.Connector, second.PolicyInstance, second.PolicyChannelType, second.ScheduleKeyID = "mattermost", "corporate", "D", "another-route"
	parse := func(second scheduleAnchorEntry) bool {
		t.Helper()
		raw, err := json.Marshal(scheduleAnchor{Version: 1, Bindings: []scheduleAnchorEntry{first, second}})
		if err != nil {
			t.Fatal(err)
		}
		_, ok := parseScheduleAnchor(raw)
		return ok
	}
	if !parse(second) {
		t.Fatal("same tenant instance binding was rejected for a distinct route")
	}
	second.GenerationID, second.OperatorBindingID = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	if parse(second) {
		t.Fatal("same instance admitted conflicting active generations")
	}
	second.InstanceID = "33333333-3333-4333-8333-333333333333"
	if !parse(second) {
		t.Fatal("distinct instance in the same workspace was rejected")
	}
}

func TestScheduleSecretFingerprintHMACEquivalence(t *testing.T) {
	a := strings.Repeat("a", 32)
	if ScheduleSecretFingerprint(a) != ScheduleSecretFingerprint(a+"\x00") {
		t.Fatal("equivalent HMAC key overlooked")
	}
	if ScheduleSecretFingerprint(a) == ScheduleSecretFingerprint(a+"b") {
		t.Fatal("distinct key found equal")
	}
}

func TestScheduleAnchorRejectsDuplicateKeyAndOperatorIdentity(t *testing.T) {
	b := bindingFixture()
	p := agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelType: "telegram-private", ChannelID: "10", Complete: true}
	e := scheduleAnchorEntry{Connector: "telegram", Source: "owner", Agent: "mark", PolicyInstance: p.Instance, PolicyChannelType: p.ChannelType, PolicyChannelID: p.ChannelID, ScheduleKeyID: b.KeyID, WorkspaceID: b.WorkspaceID, InstanceID: b.InstanceID, GenerationID: b.GenerationID, PolicyAgent: b.PolicyAgent, DeploymentID: b.DeploymentID, OperatorBindingID: b.OperatorBindingID}
	for _, mutate := range []func(*scheduleAnchorEntry){func(x *scheduleAnchorEntry) { x.PolicyChannelID = "11" }, func(x *scheduleAnchorEntry) { x.ScheduleKeyID = "other" }, func(x *scheduleAnchorEntry) {
		x.ScheduleKeyID = "other"
		x.PolicyChannelID = "11"
		x.WorkspaceID = "11111111-1111-4111-8111-111111111111"
	}} {
		other := e
		mutate(&other)
		raw, _ := json.Marshal(scheduleAnchor{Version: 1, Bindings: []scheduleAnchorEntry{e, other}})
		if matchScheduleAnchor(raw, "telegram", "owner", "mark", p, b) {
			t.Fatal("duplicate accepted")
		}
	}
}
