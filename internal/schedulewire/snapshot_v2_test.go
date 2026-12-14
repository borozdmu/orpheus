package schedulewire

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func sampleSnapshotV2(t *testing.T) SnapshotV2 {
	t.Helper()
	decoded, err := Decode([]byte(golden(t)[0].Raw))
	if err != nil {
		t.Fatal(err)
	}
	base := decoded.Snapshot()
	base.Schema = "schedule_assignment.v2"
	return SnapshotV2{Snapshot: base, DeliveryRoute: DeliveryRoute{"telegram", "bot", "10", "2bd97b82-9ec8-4865-b1fc-42a121129756"}, OperatorBinding: OperatorBinding{WorkspaceID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", InstanceID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", GenerationID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", PolicyAgent: "mark", DeploymentID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", OperatorBindingID: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"}}
}

func TestSnapshotV2ExplicitOperatorTuple(t *testing.T) {
	s := sampleSnapshotV2(t)
	raw, err := EncodeV2(s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeV2(raw)
	if err != nil || got.OperatorBinding != s.OperatorBinding || got.DeliveryRoute != s.DeliveryRoute {
		t.Fatal("v2 binding lost")
	}
	withNullGroups := strings.Replace(string(raw), `"groups":[]`, `"groups":null`, 1)
	if withNullGroups == string(raw) {
		t.Fatal("fixture must include an empty groups array")
	}
	if _, err := DecodeV2([]byte(withNullGroups)); err == nil {
		t.Fatal("null groups accepted in place of an empty array")
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	delete(object, "operator_binding")
	missing, _ := json.Marshal(object)
	if _, err := DecodeV2(missing); err == nil {
		t.Fatal("missing binding accepted")
	}
	wrong := strings.Replace(string(raw), s.OperatorBinding.GenerationID, s.OperatorBinding.InstanceID, 1)
	if _, err := DecodeV2([]byte(wrong)); err == nil {
		t.Fatal("same generation accepted")
	}
	duplicate := strings.Replace(string(raw), `"operator_binding":{`, `"operator_binding":{"workspace_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",`, 1)
	if _, err := DecodeV2([]byte(duplicate)); err == nil {
		t.Fatal("duplicate accepted")
	}
}

func TestSnapshotV2UsesDedicatedProjectionInsteadOfGenericJSONOrLogs(t *testing.T) {
	s := sampleSnapshotV2(t)
	if raw, err := json.Marshal(s); err == nil || len(raw) != 0 {
		t.Fatal("generic serialization exposed the wire snapshot")
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("synthetic snapshot guard", "snapshot", s)
	if strings.Contains(logs.String(), s.DeliveryRoute.Thread) || !strings.Contains(logs.String(), s.String()) {
		t.Fatal("snapshot was not redacted in structured logging")
	}
	wire, err := EncodeV2(s)
	if err != nil || !bytes.Contains(wire, []byte(`"thread":"`+s.DeliveryRoute.Thread+`"`)) {
		t.Fatal("dedicated encoder lost the signed coordinate")
	}
}

func TestSnapshotV2DeliveryThreadPreservesOnlySignedCoordinates(t *testing.T) {
	s := sampleSnapshotV2(t)
	for _, tc := range []struct {
		name  string
		route DeliveryRoute
	}{
		{"Telegram conversation UUID", s.DeliveryRoute},
		{"Telegram empty coordinate", DeliveryRoute{"telegram", "bot", "10", ""}},
		{"Mattermost root", DeliveryRoute{"mattermost", "bot", "channel-id", ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.DeliveryRoute = tc.route
			raw, err := EncodeV2(s)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeV2(raw)
			if err != nil || got.DeliveryRoute != tc.route {
				t.Fatal("signed coordinate not preserved")
			}
		})
	}
	s.DeliveryRoute.Thread = ""
	raw, err := EncodeV2(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, replacement := range []string{
		`"thread":null`, `"thread":0`, `"thread":" "`, `"thread":"\u0000"`,
		`"thread":"` + strings.Repeat("a", 257) + `"`,
		`"thread":"","canonical_topic":"invented"`,
	} {
		if _, err := DecodeV2([]byte(strings.Replace(string(raw), `"thread":""`, replacement, 1))); err == nil {
			t.Fatalf("accepted invalid thread or unrecognized transport proof: %q", replacement)
		}
	}
	if _, err := DecodeV2([]byte(strings.Replace(string(raw), `,"thread":""`, "", 1))); err == nil {
		t.Fatal("missing signed thread coordinate accepted")
	}
}
