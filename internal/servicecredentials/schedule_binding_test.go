package servicecredentials

import (
	"encoding/json"
	"strings"
	"testing"
)

func bindingFixture() ScheduleBinding {
	return ScheduleBinding{Schema: "schedule-agent-binding.v2", KeyID: "test-key", WorkspaceID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", InstanceID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", GenerationID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", PolicyAgent: "mark", DeploymentID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", OperatorBindingID: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", InvocationID: "ffffffff-ffff-4fff-8fff-ffffffffffff", AssignmentDigest: strings.Repeat("a", 64)}
}
func TestScheduleBindingStrict(t *testing.T) {
	b := bindingFixture()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := ParseScheduleBinding(raw); !ok || got != b {
		t.Fatal("valid binding rejected")
	}
	for name, input := range map[string]string{
		"duplicate":  strings.TrimSuffix(string(raw), "}") + `,"schema":"schedule-agent-binding.v2"}`,
		"unknown":    strings.TrimSuffix(string(raw), "}") + `,"extra":"x"}`,
		"trailing":   string(raw) + ` {}`,
		"missing":    `{"schema":"schedule-agent-binding.v2"}`,
		"null":       `null`,
		"wrong-case": strings.Replace(string(raw), `"workspace_id"`, `"Workspace_ID"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := ParseScheduleBinding([]byte(input)); ok {
				t.Fatal("invalid binding accepted")
			}
		})
	}
	for name, change := range map[string]func(*ScheduleBinding){
		"missing key":     func(b *ScheduleBinding) { b.KeyID = "" },
		"bad key":         func(b *ScheduleBinding) { b.KeyID = "bad\nkey" },
		"schema":          func(b *ScheduleBinding) { b.Schema = "v1" },
		"uppercase UUID":  func(b *ScheduleBinding) { b.WorkspaceID = strings.ToUpper(b.WorkspaceID) },
		"same generation": func(b *ScheduleBinding) { b.GenerationID = b.InstanceID },
		"bad policy":      func(b *ScheduleBinding) { b.PolicyAgent = "mark\n" },
		"bad digest":      func(b *ScheduleBinding) { b.AssignmentDigest = strings.Repeat("A", 64) },
		"nil invocation":  func(b *ScheduleBinding) { b.InvocationID = "00000000-0000-0000-0000-000000000000" },
	} {
		t.Run(name, func(t *testing.T) {
			v := b
			change(&v)
			if v.Valid() {
				t.Fatal("invalid value accepted")
			}
		})
	}
}
func TestOperatorTupleValidationDoesNotAuthenticateBinding(t *testing.T) {
	binding := bindingFixture()
	binding.KeyID = ""
	binding.InvocationID = ""
	binding.AssignmentDigest = ""
	if !binding.ValidOperatorTuple() {
		t.Fatal("valid correlation tuple rejected")
	}
	if binding.Valid() {
		t.Fatal("correlation tuple without a key and invocation accepted as a full binding")
	}
	binding.GenerationID = binding.InstanceID
	if binding.ValidOperatorTuple() {
		t.Fatal("identical instance and generation accepted")
	}
}

func TestScheduleAnchorMissingDenies(t *testing.T) {
	if v, err := NewScheduleVerifier(nil, nil, nil, nil); err == nil || v.Ready() {
		t.Fatal("missing trust anchor accepted")
	}
}
func TestScheduleConfigDigestTracksConfiguration(t *testing.T) {
	a := Config{Endpoint: "https://one.invalid"}
	b := a
	b.Endpoint = "https://two.invalid"
	x, e := ScheduleConfigDigest(a)
	if e != nil {
		t.Fatal(e)
	}
	y, e := ScheduleConfigDigest(b)
	if e != nil || x == y {
		t.Fatal("config change not reflected")
	}
}
