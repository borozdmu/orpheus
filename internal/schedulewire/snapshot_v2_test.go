package schedulewire

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSnapshotV2ExplicitOperatorTuple(t *testing.T) {
	decoded, err := Decode([]byte(golden(t)[0].Raw))
	if err != nil {
		t.Fatal(err)
	}
	base := decoded.Snapshot()
	base.Schema = "schedule_assignment.v2"
	s := SnapshotV2{Snapshot: base, DeliveryRoute: DeliveryRoute{"telegram", "bot", "10", "conversation-id"}, OperatorBinding: OperatorBinding{WorkspaceID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", InstanceID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", GenerationID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", PolicyAgent: "mark", DeploymentID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", OperatorBindingID: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"}}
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
