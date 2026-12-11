package servicecredentials

import (
	"encoding/json"
	"testing"
)

func TestScheduleAnchorExactBinding(t *testing.T) {
	b := bindingFixture()
	e := scheduleAnchorEntry{Connector: "telegram", Source: "owner", Agent: "mark", WorkspaceID: b.WorkspaceID, InstanceID: b.InstanceID, GenerationID: b.GenerationID, PolicyAgent: b.PolicyAgent, DeploymentID: b.DeploymentID, OperatorBindingID: b.OperatorBindingID}
	a := scheduleAnchor{Version: 1, Bindings: []scheduleAnchorEntry{e}}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if !matchScheduleAnchor(raw, "telegram", "owner", "mark", b) {
		t.Fatal("exact binding rejected")
	}
	for _, x := range []struct {
		connector, source, agent string
		binding                  ScheduleBinding
	}{
		{"mattermost", "owner", "mark", b}, {"telegram", "other", "mark", b}, {"telegram", "owner", "other", b},
	} {
		if matchScheduleAnchor(raw, x.connector, x.source, x.agent, x.binding) {
			t.Fatal("wrong selector accepted")
		}
	}
	changed := b
	changed.GenerationID = "11111111-1111-4111-8111-111111111111"
	if matchScheduleAnchor(raw, "telegram", "owner", "mark", changed) {
		t.Fatal("changed generation accepted")
	}
	other := b
	other.WorkspaceID = "11111111-1111-4111-8111-111111111111"
	other.InstanceID = "22222222-2222-4222-8222-222222222222"
	other.GenerationID = "33333333-3333-4333-8333-333333333333"
	other.OperatorBindingID = "44444444-4444-4444-8444-444444444444"
	second := e
	second.WorkspaceID, second.InstanceID, second.GenerationID, second.OperatorBindingID = other.WorkspaceID, other.InstanceID, other.GenerationID, other.OperatorBindingID
	a.Bindings = append(a.Bindings, second)
	raw, err = json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if !matchScheduleAnchor(raw, "telegram", "owner", "mark", b) || !matchScheduleAnchor(raw, "telegram", "owner", "mark", other) {
		t.Fatal("shared deployment denied")
	}
	cross := b
	cross.WorkspaceID = other.WorkspaceID
	if matchScheduleAnchor(raw, "telegram", "owner", "mark", cross) {
		t.Fatal("cross-workspace tuple accepted")
	}
	a.Bindings = append(a.Bindings, e)
	raw, err = json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if matchScheduleAnchor(raw, "telegram", "owner", "mark", b) {
		t.Fatal("duplicate anchor accepted")
	}
}
