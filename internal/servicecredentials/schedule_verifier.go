package servicecredentials

import (
	"crypto/sha256"
	"errors"
	"maps"
	"net/http"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/operatorfile"
)

// ScheduleSecretFingerprint compares the effective HMAC key (RFC 2104),
// including long keys and keys with trailing zero bytes. It is not logged.
func ScheduleSecretFingerprint(secret string) [sha256.Size]byte {
	var block [sha256.BlockSize]byte
	if len(secret) > len(block) {
		digest := sha256.Sum256([]byte(secret))
		copy(block[:], digest[:])
	} else {
		copy(block[:], secret)
	}
	return sha256.Sum256(block[:])
}

func ReadScheduleKeyFile(path, gid string) (string, bool) {
	group, err := operatorfile.Group(gid)
	if err != nil {
		return "", false
	}
	raw, err := operatorfile.Read(path, group, 32, 4096)
	return string(raw), err == nil
}

// ScheduleVerifier is provisioned only by the authenticated Store's operator.
// It contains no other tenant's paths, key fingerprints, or secret values.
type ScheduleVerifier struct {
	path, gid  string
	anchorHash [sha256.Size]byte
	keys       map[string]scheduleKeyFile
	profiles   map[string]string
}

// ScheduleKeyLocation identifies a signer file and its dedicated non-root group.
type ScheduleKeyLocation struct {
	Path          string `json:"path"`
	SignerGID     string `json:"signer_gid"`
	AllowFullText bool   `json:"allow_full_text,omitzero"`
}

type scheduleKeyFile struct {
	location    ScheduleKeyLocation
	fingerprint [sha256.Size]byte
}

// ScheduleAnchorOwner contains only registry identifiers for supervisor-wide
// ownership checks. Multiple routes in one tenant may repeat an identity.
type ScheduleAnchorOwner struct {
	WorkspaceID       string
	InstanceID        string
	OperatorBindingID string
	GenerationID      string
}

// ScheduleAnchorInventory is a validated snapshot of a protected anchor. The
// verifier pins its fingerprint so a replacement cannot bypass supervisor checks.
type ScheduleAnchorInventory struct {
	path, gid   string
	fingerprint [sha256.Size]byte
	anchor      scheduleAnchor
}

func ReadScheduleAnchorInventory(path, gid string) (*ScheduleAnchorInventory, error) {
	invalid := errors.New("schedule anchor unavailable")
	group, err := operatorfile.Group(gid)
	if err != nil {
		return nil, invalid
	}
	raw, err := operatorfile.Read(path, group, 1, 65536)
	if err != nil {
		return nil, invalid
	}
	anchor, ok := parseScheduleAnchor(raw)
	if !ok {
		return nil, invalid
	}
	return &ScheduleAnchorInventory{path: path, gid: gid, fingerprint: sha256.Sum256(raw), anchor: anchor}, nil
}

func (i *ScheduleAnchorInventory) Owners() []ScheduleAnchorOwner {
	owners := make([]ScheduleAnchorOwner, 0, len(i.anchor.Bindings))
	for _, binding := range i.anchor.Bindings {
		owners = append(owners, ScheduleAnchorOwner{WorkspaceID: binding.WorkspaceID, InstanceID: binding.InstanceID, OperatorBindingID: binding.OperatorBindingID, GenerationID: binding.GenerationID})
	}
	return owners
}

// NewScheduleVerifier accepts only an anchor and key files preapproved by the
// supervisor. It never uses an environment fallback or a request path assertion.
func NewScheduleVerifier(inventory *ScheduleAnchorInventory, files map[string]ScheduleKeyLocation, profiles map[string]string, approved map[string][sha256.Size]byte) (*ScheduleVerifier, error) {
	invalid := errors.New("schedule verifier configuration unavailable")
	if inventory == nil || len(inventory.anchor.Bindings) == 0 || len(inventory.anchor.Bindings) != len(files) {
		return nil, invalid
	}
	v := &ScheduleVerifier{path: inventory.path, gid: inventory.gid, anchorHash: inventory.fingerprint, profiles: maps.Clone(profiles), keys: make(map[string]scheduleKeyFile)}
	seen := make(map[[sha256.Size]byte]bool)
	groups := make(map[string]bool)
	for _, binding := range inventory.anchor.Bindings {
		file := files[binding.ScheduleKeyID]
		fingerprint, ok := approved[file.Path]
		if !ok || seen[fingerprint] || groups[file.SignerGID] || file.SignerGID == inventory.gid || !validSelector(profiles[binding.Agent]) || file.Path == inventory.path {
			return nil, invalid
		}
		seen[fingerprint], groups[file.SignerGID] = true, true
		v.keys[binding.ScheduleKeyID] = scheduleKeyFile{location: file, fingerprint: fingerprint}
	}
	if _, ok := v.currentAnchor(); !ok {
		return nil, invalid
	}
	return v, nil
}

func (v *ScheduleVerifier) Profile(agent string) string {
	if v == nil {
		return ""
	}
	return v.profiles[agent]
}

// Ready derives readiness from the protected, supervisor-approved configuration.
func (v *ScheduleVerifier) Ready() bool {
	_, ok := v.currentAnchor()
	return ok
}

func (v *ScheduleVerifier) currentAnchor() (scheduleAnchor, bool) {
	if v == nil || len(v.keys) == 0 {
		return scheduleAnchor{}, false
	}
	group, err := operatorfile.Group(v.gid)
	if err != nil {
		return scheduleAnchor{}, false
	}
	raw, err := operatorfile.Read(v.path, group, 1, 65536)
	if err != nil || sha256.Sum256(raw) != v.anchorHash {
		return scheduleAnchor{}, false
	}
	for _, file := range v.keys {
		if secret, ok := ReadScheduleKeyFile(file.location.Path, file.location.SignerGID); !ok || ScheduleSecretFingerprint(secret) != file.fingerprint {
			return scheduleAnchor{}, false
		}
	}
	return parseScheduleAnchor(raw)
}

func (v *ScheduleVerifier) Verify(a agentcontract.Assignment, binding ScheduleBinding, path string, key uuid.UUID, digest [sha256.Size]byte, signature string) bool {
	if binding.InvocationID != a.InvocationID.String() || binding.AssignmentDigest != a.Confirmation.Digest {
		return false
	}
	anchor, ok := v.currentAnchor()
	if !ok || !anchor.matches(a.Delivery.Connector, a.Delivery.Source, a.Agent, SchedulePolicyAudience(a), binding) {
		return false
	}
	file := v.keys[binding.KeyID]
	secret, ok := ReadScheduleKeyFile(file.location.Path, file.location.SignerGID)
	return ok && ScheduleSecretFingerprint(secret) == file.fingerprint && agentcontract.VerifyScheduleRequest(secret, path, key, digest, signature)
}

// fullTextKey verifies the current root-enrolled purpose key. Never expose
// its bytes to handler/query code.
func (v *ScheduleVerifier) fullTextKey(keyID string) (string, bool) {
	if v == nil {
		return "", false
	}
	file, ok := v.keys[keyID]
	if !ok || !file.location.AllowFullText || !v.Ready() {
		return "", false
	}
	secret, ok := ReadScheduleKeyFile(file.location.Path, file.location.SignerGID)
	return secret, ok && ScheduleSecretFingerprint(secret) == file.fingerprint
}

// VerifyFullTextRequest rechecks a stored final-body signature, not transport
// freshness. The additional pre-body proof is required at ingress.
func (v *ScheduleVerifier) VerifyFullTextRequest(keyID, path string, key uuid.UUID, digest [sha256.Size]byte, signature string) bool {
	secret, ok := v.fullTextKey(keyID)
	return ok && agentcontract.VerifyScheduleRequest(secret, path, key, digest, signature)
}

func (v *ScheduleVerifier) VerifyFullTextRead(r *http.Request, p agentcontract.ScheduleBodyProof, key uuid.UUID, digest [sha256.Size]byte, signature string) bool {
	secret, ok := v.fullTextKey(p.KeyID)
	return ok && agentcontract.VerifyScheduleRequest(secret, r.URL.Path, key, digest, signature) && agentcontract.VerifyScheduleBodyProof(r, p, secret)
}

// InstallationRouteCurrent checks the live full-text admission enrollment
// without constructing an invocation or accepting a caller-provided selector.
func (v *ScheduleVerifier) InstallationRouteCurrent(b ScheduleBinding, key, connector, source, instance, channelType, channelID string) bool {
	anchor, ok := v.currentAnchor()
	if !ok || !b.ValidOperatorTuple() || !v.keys[key].location.AllowFullText {
		return false
	}
	for _, e := range anchor.Bindings {
		if e.Connector == connector && e.Source == source && e.Agent == b.PolicyAgent && e.PolicyInstance == instance && e.PolicyChannelType == channelType && e.PolicyChannelID == channelID && e.ScheduleKeyID == key && e.WorkspaceID == b.WorkspaceID && e.InstanceID == b.InstanceID && e.GenerationID == b.GenerationID && e.DeploymentID == b.DeploymentID && e.OperatorBindingID == b.OperatorBindingID && e.PolicyAgent == b.PolicyAgent {
			return true
		}
	}
	return false
}
