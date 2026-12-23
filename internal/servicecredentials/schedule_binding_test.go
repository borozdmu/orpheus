package servicecredentials

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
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

func TestScheduleAnchorAllowsSameRouteDifferentSignedPlacement(t *testing.T) {
	first := bindingFixture()
	second := first
	second.KeyID, second.WorkspaceID, second.InstanceID, second.GenerationID, second.OperatorBindingID = "other-key", "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", "00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000004"
	policy := agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelID: "-10", ChannelType: "telegram-managed", Complete: true}
	entry := func(b ScheduleBinding) scheduleAnchorEntry {
		return scheduleAnchorEntry{Connector: "telegram", Source: "shared-source", Agent: "mark", PolicyInstance: policy.Instance, PolicyChannelType: policy.ChannelType, PolicyChannelID: policy.ChannelID, ScheduleKeyID: b.KeyID, WorkspaceID: b.WorkspaceID, InstanceID: b.InstanceID, GenerationID: b.GenerationID, PolicyAgent: b.PolicyAgent, DeploymentID: b.DeploymentID, OperatorBindingID: b.OperatorBindingID}
	}
	raw, err := json.Marshal(scheduleAnchor{Version: 1, Bindings: []scheduleAnchorEntry{entry(first), entry(second)}})
	if err != nil {
		t.Fatal(err)
	}
	match := func(b ScheduleBinding) bool {
		return matchScheduleAnchor(raw, "telegram", "shared-source", "mark", policy, b)
	}
	if !match(first) || !match(second) {
		t.Fatal("distinct protected placements sharing the same exact route were rejected")
	}
	second.KeyID = first.KeyID
	if match(second) {
		t.Fatal("wrong workspace signing key was adopted")
	}
	first.WorkspaceID = second.WorkspaceID
	if match(first) {
		t.Fatal("mixed placement fields accepted")
	}
}

func occurrenceFixture(mode string) (ScheduleAdmissionProof, agentcontract.Assignment) {
	b := bindingFixture()
	b.PolicyAgent = "demo-agent"
	author := agentcontract.Principal{Namespace: "telegram:dm", ID: "101", PrincipalID: "1"}
	assignment := agentcontract.Assignment{Schema: agentcontract.Version, Agent: b.PolicyAgent, Author: author, Readers: []agentcontract.Principal{author}, Text: "brief", Confirmation: agentcontract.Confirmation{Digest: b.AssignmentDigest}, Delivery: agentcontract.Route{Connector: "telegram", Source: "bot", Chat: "101"}}
	assignment.InvocationID = uuid.MustParse(b.InvocationID)
	assignment.ScheduledText = &agentcontract.ScheduledText{Schema: agentcontract.ScheduledFullTextSchema, WorkspaceID: b.WorkspaceID, ScheduleID: "12121212-1212-4121-8121-121212121212", OccurrenceID: b.InvocationID, PrefixBytes: 0, BriefSHA256: scheduleHashPattern}
	assignment.Audience = agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelID: "101", ChannelType: "telegram-private", Complete: true}
	switch mode {
	case "private-group":
		groupAuthor := author
		groupAuthor.Namespace = "telegram:group"
		assignment.PrivateGroup = &agentcontract.PrivateGroup{Author: groupAuthor, Readers: []agentcontract.Principal{groupAuthor}, Audience: agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelID: "-101", ChannelType: "telegram-managed", Complete: true}}
	case "group":
		assignment.Audience = agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelID: "-101", ChannelType: "telegram-managed", Complete: true}
		assignment.Delivery.Chat = "-101"
	}
	return ScheduleAdmissionProof{Version: 2, FullText: true, Binding: b, Connector: "telegram", Source: "bot", Agent: b.PolicyAgent}, assignment
}

var scheduleHashPattern = strings.Repeat("a", 64)

func TestScheduleOccurrenceMattermostAudience(t *testing.T) {
	proof, a := occurrenceFixture("direct")
	a.Agent, proof.Agent, proof.Binding.PolicyAgent = "mark", "mark", "mark"
	a.Delivery.Connector, proof.Connector, a.ContinuousRun = "mattermost", "mattermost", true
	a.Author.ID, a.Audience.Instance = strings.Repeat("a", 26), "https://mattermost.example"
	a.Audience.ChannelID = strings.Repeat("c", 26)
	a.Delivery.Chat = a.Audience.ChannelID
	for _, kind := range []string{"D", "G", "P", "O"} {
		a.Audience.ChannelType = kind
		if kind == "O" {
			a.Audience.Kind = "team-current"
			a.Audience.Groups = []agentcontract.AudienceGroup{{Instance: a.Audience.Instance, TeamID: "team", Revision: "1"}}
		}
		got, ok := proof.occurrence(a, "reports")
		if !ok || (got.Mode == "direct") != (kind == "D") {
			t.Fatal("wrong occurrence mode", kind)
		}
		a.Audience.Complete = false
		if _, ok := proof.occurrence(a, "reports"); ok {
			t.Fatal("incomplete audience", kind)
		}
		a.Audience.Complete = true
	}
}

func TestScheduleOccurrenceUsesOnlyTrustedFullPlannedProjection(t *testing.T) {
	for _, mode := range []string{"direct", "group", "private-group"} {
		proof, assignment := occurrenceFixture(mode)
		got, ok := proof.occurrence(assignment, "reports")
		if !ok || got.Mode != mode || got.ScheduleID != assignment.ScheduledText.ScheduleID || got.WorkspaceID != proof.Binding.WorkspaceID || got.InvocationID != proof.Binding.InvocationID || got.AssignmentDigest != proof.Binding.AssignmentDigest || got.PolicyAgent != proof.Binding.PolicyAgent || got.Connector != "telegram" || got.Source != "bot" || got.SessionProfile != "reports" {
			t.Fatalf("valid %s occurrence rejected: %+v", mode, got)
		}
		raw, err := json.Marshal(got)
		if err != nil || strings.Contains(string(raw), assignment.Text) {
			t.Fatalf("occurrence leaked text or failed to encode: %s", raw)
		}
		proof.FullText = false
		if _, ok := proof.occurrence(assignment, "reports"); ok {
			t.Fatalf("%s accepted non-full proof", mode)
		}
	}
	proof, assignment := occurrenceFixture("private-group")
	assignment.Delivery.Chat = "999"
	if _, ok := proof.occurrence(assignment, "reports"); ok {
		t.Fatal("private-group with delivery chat different from personal author id accepted")
	}
	proof, assignment = occurrenceFixture("private-group")
	assignment.PrivateGroup.Audience.ChannelID = "101"
	if _, ok := proof.occurrence(assignment, "reports"); ok {
		t.Fatal("private-group without negative policy group accepted")
	}
	proof, assignment = occurrenceFixture("direct")
	assignment.ScheduledText.OccurrenceID = "13131313-1313-4131-8131-131313131313"
	if _, ok := proof.occurrence(assignment, "reports"); ok {
		t.Fatal("occurrence different from invocation accepted")
	}
}

func TestScheduleOccurrenceNeedsExactWorkspaceAndAgent(t *testing.T) {
	proof, assignment := occurrenceFixture("group")
	assignment.ScheduledText.WorkspaceID = "00000000-0000-4000-8000-000000000099"
	if _, ok := proof.occurrence(assignment, "reports"); ok {
		t.Fatal("wrong workspace accepted")
	}
	proof, assignment = occurrenceFixture("group")
	proof.Binding.PolicyAgent = "other"
	if _, ok := proof.occurrence(assignment, "reports"); ok {
		t.Fatal("wrong policy agent accepted")
	}
}
