package servicecredentials

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
)

// ScheduleBinding is signed by the connector as part of the raw request. It is
// an assertion only; it is not authority until compared with the operator file.
type ScheduleBinding struct {
	Schema            string `json:"schema"`
	KeyID             string `json:"key_id"`
	WorkspaceID       string `json:"workspace_id"`
	InstanceID        string `json:"instance_id"`
	GenerationID      string `json:"generation_id"`
	PolicyAgent       string `json:"policy_agent"`
	DeploymentID      string `json:"deployment_id"`
	OperatorBindingID string `json:"operator_binding_id"`
	InvocationID      string `json:"invocation_id"`
	AssignmentDigest  string `json:"assignment_digest"`
}

type scheduleAnchorEntry struct {
	Connector         string `json:"connector"`
	Source            string `json:"source"`
	Agent             string `json:"agent"`
	PolicyInstance    string `json:"policy_instance"`
	PolicyChannelType string `json:"policy_channel_type"`
	PolicyChannelID   string `json:"policy_channel_id"`
	ScheduleKeyID     string `json:"schedule_key_id"`
	WorkspaceID       string `json:"workspace_id"`
	InstanceID        string `json:"instance_id"`
	GenerationID      string `json:"generation_id"`
	PolicyAgent       string `json:"policy_agent"`
	DeploymentID      string `json:"deployment_id"`
	OperatorBindingID string `json:"operator_binding_id"`
}
type scheduleAnchor struct {
	Version  int                   `json:"version"`
	Bindings []scheduleAnchorEntry `json:"bindings"`
}

// ScheduleAdmissionProof is encrypted with run credentials, never model input.
type ScheduleAdmissionProof struct {
	Version             int             `json:"version"`
	Binding             ScheduleBinding `json:"binding"`
	Connector           string          `json:"connector"`
	Source              string          `json:"source"`
	Agent               string          `json:"agent"`
	Path                string          `json:"path"`
	Key                 uuid.UUID       `json:"key"`
	RequestSHA256       string          `json:"request_sha256"`
	Signature           string          `json:"signature"`
	ConfigSHA256        string          `json:"config_sha256"`
	RunModelSHA256      string          `json:"run_model_sha256,omitzero"`
	SessionConfigSHA256 string          `json:"session_config_sha256"`
	SessionID           uuid.UUID       `json:"session_id"`
	RunID               uuid.UUID       `json:"run_id"`
	FullText            bool            `json:"full_text,omitzero"`
}

// AllowsGenericRetention checks correlation of a trusted ScheduleProof already
// verified by Core admission (or read from the encrypted accepted run state).
// It does not itself verify the selector or invent issuer/tenant authority.
func (p *ScheduleAdmissionProof) AllowsGenericRetention(cfg Config, a agentcontract.Assignment) bool {
	if p == nil || p.Version != 2 || !p.Binding.Valid() || !a.RetainedTelegramShape() ||
		p.Key == uuid.Nil || !scheduleHash.MatchString(p.RequestSHA256) || !scheduleHash.MatchString(p.Signature) ||
		p.Agent != a.Agent || p.Binding.PolicyAgent != a.Agent || p.Connector != a.Delivery.Connector || p.Source != a.Delivery.Source ||
		p.Binding.InvocationID != a.InvocationID.String() || p.Binding.AssignmentDigest != a.Confirmation.Digest {
		return false
	}
	hash, err := ScheduleConfigDigest(cfg)
	return err == nil && hash == p.ConfigSHA256
}

// A server-issued assertion on the existing authenticated Core→Provider
// channel. It is not accepted from AccessContext or client JSON.
type scheduleRetention struct {
	Schema            string `json:"schema"`
	WorkspaceID       string `json:"workspace_id"`
	InstanceID        string `json:"instance_id"`
	GenerationID      string `json:"generation_id"`
	DeploymentID      string `json:"deployment_id"`
	OperatorBindingID string `json:"operator_binding_id"`
	PolicyAgent       string `json:"policy_agent"`
	InvocationID      string `json:"invocation_id"`
	AssignmentDigest  string `json:"assignment_digest"`
	Connector         string `json:"connector"`
	Source            string `json:"source"`
	SessionProfile    string `json:"session_profile"`
}

func (p *ScheduleAdmissionProof) retention(profile string) scheduleRetention {
	b := p.Binding
	return scheduleRetention{Schema: "schedule-retention.v1", WorkspaceID: b.WorkspaceID, InstanceID: b.InstanceID, GenerationID: b.GenerationID, DeploymentID: b.DeploymentID, OperatorBindingID: b.OperatorBindingID, PolicyAgent: b.PolicyAgent, InvocationID: b.InvocationID, AssignmentDigest: b.AssignmentDigest, Connector: p.Connector, Source: p.Source, SessionProfile: profile}
}

var scheduleKeyID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

func ValidScheduleKeyID(id string) bool { return scheduleKeyID.MatchString(id) }

var scheduleHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

func validID(s string, v4 bool) bool {
	u, e := uuid.Parse(s)
	return e == nil && u != uuid.Nil && u.String() == s && (!v4 || u.Version() == 4)
}
func validSelector(s string) bool {
	return s != "" && len(s) <= 256 && utf8.ValidString(s) && !strings.ContainsRune(s, '\ufffd') && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n")
}

// ValidOperatorTuple validates only the six non-secret correlation fields. It
// does not authenticate a connector, key, invocation, or permission.
func (b ScheduleBinding) ValidOperatorTuple() bool {
	return validID(b.WorkspaceID, false) && validID(b.InstanceID, true) && validID(b.GenerationID, true) && b.InstanceID != b.GenerationID && agentcontract.ValidPolicyAgent(b.PolicyAgent) && validID(b.DeploymentID, true) && validID(b.OperatorBindingID, true)
}

func (b ScheduleBinding) Valid() bool {
	return b.Schema == "schedule-agent-binding.v2" && ValidScheduleKeyID(b.KeyID) && b.ValidOperatorTuple() && validID(b.InvocationID, false) && scheduleHash.MatchString(b.AssignmentDigest)
}
func ParseScheduleBinding(raw []byte) (ScheduleBinding, bool) {
	var b ScheduleBinding
	ok := strictObject(raw, &b) && b.Valid()
	return b, ok
}
func ScheduleConfigDigest(c Config) (string, error) {
	b, e := json.Marshal(c)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// SchedulePolicyAudience selects the signed policy side, not the delivery chat.
func SchedulePolicyAudience(a agentcontract.Assignment) agentcontract.Audience {
	if a.PrivateGroup != nil {
		return a.PrivateGroup.Audience
	}
	return a.Audience
}

func (e scheduleAnchorEntry) binding(invocation, digest string) ScheduleBinding {
	return ScheduleBinding{Schema: "schedule-agent-binding.v2", KeyID: e.ScheduleKeyID, WorkspaceID: e.WorkspaceID, InstanceID: e.InstanceID, GenerationID: e.GenerationID, PolicyAgent: e.PolicyAgent, DeploymentID: e.DeploymentID, OperatorBindingID: e.OperatorBindingID, InvocationID: invocation, AssignmentDigest: digest}
}

type scheduleAnchorSelector struct {
	connector, source, agent, instance, channelType, channelID string
	workspace, agentInstance, generation                       string
}

func (e scheduleAnchorEntry) selector() scheduleAnchorSelector {
	return scheduleAnchorSelector{e.Connector, e.Source, e.Agent, e.PolicyInstance, e.PolicyChannelType, e.PolicyChannelID, e.WorkspaceID, e.InstanceID, e.GenerationID}
}

func (a scheduleAnchor) matches(connector, source, agent string, policy agentcontract.Audience, binding ScheduleBinding) bool {
	if !binding.Valid() || policy.Kind != "exact" || policy.Validate() != nil {
		return false
	}
	selector := scheduleAnchorSelector{connector, source, agent, policy.Instance, policy.ChannelType, policy.ChannelID, binding.WorkspaceID, binding.InstanceID, binding.GenerationID}
	for _, e := range a.Bindings {
		if e.selector() == selector {
			return e.binding(binding.InvocationID, binding.AssignmentDigest) == binding
		}
	}
	return false
}

func matchScheduleAnchor(raw []byte, connector, source, agent string, policy agentcontract.Audience, binding ScheduleBinding) bool {
	anchor, ok := parseScheduleAnchor(raw)
	return ok && anchor.matches(connector, source, agent, policy, binding)
}

func parseScheduleAnchor(raw []byte) (scheduleAnchor, bool) {
	var anchor scheduleAnchor
	if !strictObject(raw, &anchor) || anchor.Version != 1 || len(anchor.Bindings) == 0 {
		return scheduleAnchor{}, false
	}
	seen := map[scheduleAnchorSelector]bool{}
	keyIDs := map[string]bool{}
	generations := map[string]ScheduleBinding{}
	operators := map[string]ScheduleBinding{}
	instances := map[[2]string]ScheduleBinding{}
	for _, e := range anchor.Bindings {
		probe := e.binding("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", strings.Repeat("a", 64))
		key := e.selector()
		// Check each selector and full operator identity independently of any request.
		if !validSelector(e.Connector) || !validSelector(e.Source) || !agentcontract.ValidPolicyAgent(e.Agent) || !validSelector(e.PolicyInstance) || !validSelector(e.PolicyChannelType) || !validSelector(e.PolicyChannelID) || !probe.Valid() || keyIDs[e.ScheduleKeyID] || seen[key] {
			return scheduleAnchor{}, false
		}
		identity := probe
		identity.KeyID = ""
		if previous, exists := generations[e.GenerationID]; exists && previous != identity {
			return scheduleAnchor{}, false
		}
		if previous, exists := operators[e.OperatorBindingID]; exists && previous != identity {
			return scheduleAnchor{}, false
		}
		instance := [2]string{e.WorkspaceID, e.InstanceID}
		if previous, exists := instances[instance]; exists && previous != identity {
			return scheduleAnchor{}, false
		}
		seen[key], keyIDs[e.ScheduleKeyID] = true, true
		generations[e.GenerationID], operators[e.OperatorBindingID], instances[instance] = identity, identity, identity
	}
	return anchor, true
}

func strictObject(raw []byte, target any) bool {
	// The v2 decoder rejects duplicate names, invalid UTF-8/UTF-16, unknown
	// names and case aliases before exact operator name matching.
	return jsonv2.Unmarshal(raw, target, jsonv2.RejectUnknownMembers(true)) == nil
}
