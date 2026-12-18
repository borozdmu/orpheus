package schedulewire

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store"
)

// OperatorBinding is a correlation assertion from the persisted Core receipt.
// A decoded value is not authenticated and is never a Provider permission.
type OperatorBinding struct {
	WorkspaceID       string `json:"workspace_id"`
	InstanceID        string `json:"instance_id"`
	GenerationID      string `json:"generation_id"`
	PolicyAgent       string `json:"policy_agent"`
	DeploymentID      string `json:"deployment_id"`
	OperatorBindingID string `json:"operator_binding_id"`
}

// DeliveryRoute contains signed assignment coordinates, not transport-native topic proof.
// A blank Thread is a signed coordinate, not evidence that the route has no topic.
type DeliveryRoute struct {
	Connector string `json:"connector"`
	Source    string `json:"source"`
	Chat      string `json:"chat"`
	Thread    string `json:"thread"`
}

func (r DeliveryRoute) valid() bool {
	if r.Connector == "" || r.Source == "" || r.Chat == "" {
		return false
	}
	for _, value := range []string{r.Connector, r.Source, r.Chat, r.Thread} {
		if len(value) > 256 || !utf8.ValidString(value) || strings.TrimSpace(value) != value || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
			return false
		}
	}
	return true
}

type SnapshotV2 struct {
	Snapshot
	DeliveryRoute   DeliveryRoute   `json:"delivery_route"`
	OperatorBinding OperatorBinding `json:"operator_binding"`
}

func (SnapshotV2) String() string         { return "[redacted schedule snapshot v2]" }
func (s SnapshotV2) GoString() string     { return s.String() }
func (s SnapshotV2) LogValue() slog.Value { return slog.StringValue(s.String()) }
func (SnapshotV2) MarshalJSON() ([]byte, error) {
	return nil, errors.New("schedule snapshot v2 must use the dedicated wire encoder")
}

// FromLocalSnapshotV2 does not perform I/O or authenticate the source. The
// consumer must authenticate Core, correlate and consume the nonce, and check
// current Provider enrollment and rights independently.
func FromLocalSnapshotV2(v store.LocalScheduleAssignmentSnapshot) (SnapshotV2, error) {
	b := v.OperatorBinding
	if !DeliveryRoute(v.DeliveryRoute).valid() || !b.Valid() || b.InvocationID != v.InvocationID.String() || b.AssignmentDigest != v.AssignmentDigest {
		return SnapshotV2{}, errInvalid
	}
	base, err := FromLocalSnapshot(v)
	if err != nil {
		return SnapshotV2{}, err
	}
	base.Schema = "schedule_assignment.v2"
	out := SnapshotV2{Snapshot: base, DeliveryRoute: DeliveryRoute(v.DeliveryRoute), OperatorBinding: OperatorBinding{WorkspaceID: b.WorkspaceID, InstanceID: b.InstanceID, GenerationID: b.GenerationID, PolicyAgent: b.PolicyAgent, DeploymentID: b.DeploymentID, OperatorBindingID: b.OperatorBindingID}}
	return out, nil
}

// DecodeV2 rejects ambiguity and returns an unauthenticated assertion.
func DecodeV2(raw []byte) (SnapshotV2, error) {
	if len(raw) == 0 || len(raw) > MaxBytes || !utf8.Valid(raw) || !validUnicodeEscapes(raw) {
		return SnapshotV2{}, errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	v, err := value(d, 0)
	if err != nil {
		return SnapshotV2{}, errInvalid
	}
	if _, err = d.Token(); !errors.Is(err, io.EOF) {
		return SnapshotV2{}, errInvalid
	}
	m, ok := keys(v, "schema", "request_id", "challenge", "purpose", "invocation_id", "credential_id", "assignment_digest", "agent", "session_profile", "local_retained", "kind", "delivery", "policy", "observed_at", "expires_at", "delivery_route", "operator_binding")
	if !ok || m["schema"] != "schedule_assignment.v2" {
		return SnapshotV2{}, errInvalid
	}
	if _, ok = keys(m["operator_binding"], "workspace_id", "instance_id", "generation_id", "policy_agent", "deployment_id", "operator_binding_id"); !ok {
		return SnapshotV2{}, errInvalid
	}
	route, ok := keys(m["delivery_route"], "connector", "source", "chat", "thread")
	if !ok {
		return SnapshotV2{}, errInvalid
	}
	// encoding/json would turn null into the valid empty coordinate.
	if _, ok = route["thread"].(string); !ok {
		return SnapshotV2{}, errInvalid
	}
	delete(m, "delivery_route")
	delete(m, "operator_binding")
	m["schema"] = "schedule_assignment.v1"
	baseRaw, err := json.Marshal(m)
	if err != nil {
		return SnapshotV2{}, errInvalid
	}
	base, err := Decode(baseRaw)
	if err != nil {
		return SnapshotV2{}, err
	}
	var out SnapshotV2
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&out) != nil {
		return SnapshotV2{}, errInvalid
	}
	b := out.OperatorBinding
	check := servicecredentials.ScheduleBinding{Schema: "schedule-agent-binding.v2", WorkspaceID: b.WorkspaceID, InstanceID: b.InstanceID, GenerationID: b.GenerationID, PolicyAgent: b.PolicyAgent, DeploymentID: b.DeploymentID, OperatorBindingID: b.OperatorBindingID, InvocationID: out.InvocationID, AssignmentDigest: out.AssignmentDigest}
	if !out.DeliveryRoute.valid() || !check.ValidOperatorTuple() || base.Snapshot().InvocationID != out.InvocationID {
		return SnapshotV2{}, errInvalid
	}
	return out, nil
}
func EncodeV2(s SnapshotV2) ([]byte, error) {
	type wireSnapshot SnapshotV2
	raw, err := json.Marshal(wireSnapshot(s))
	if err != nil || len(raw) > MaxBytes {
		return nil, errInvalid
	}
	if _, err = DecodeV2(raw); err != nil {
		return nil, errInvalid
	}
	return raw, nil
}
