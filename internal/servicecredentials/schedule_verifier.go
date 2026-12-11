package servicecredentials

import (
	"crypto/sha256"
	"errors"
	"maps"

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

type scheduleKeyFile struct {
	path        string
	fingerprint [sha256.Size]byte
}

// NewScheduleVerifier accepts only a structurally valid anchor and matching
// key files preapproved by the process-wide supervisor. It never falls back
// to the process environment or uses a path provided by an API caller.
func NewScheduleVerifier(path, gid string, files, profiles map[string]string, approved map[string][sha256.Size]byte) (*ScheduleVerifier, error) {
	invalid := errors.New("schedule verifier configuration unavailable")
	group, err := operatorfile.Group(gid)
	if err != nil {
		return nil, invalid
	}
	raw, err := operatorfile.Read(path, group, 1, 65536)
	if err != nil {
		return nil, invalid
	}
	anchor, ok := parseScheduleAnchor(raw)
	if !ok || len(anchor.Bindings) != len(files) {
		return nil, invalid
	}
	v := &ScheduleVerifier{path: path, gid: gid, anchorHash: sha256.Sum256(raw), profiles: maps.Clone(profiles), keys: make(map[string]scheduleKeyFile)}
	seen := make(map[[sha256.Size]byte]bool)
	for _, binding := range anchor.Bindings {
		file := files[binding.ScheduleKeyID]
		fingerprint, ok := approved[file]
		if !ok || seen[fingerprint] || !validSelector(profiles[binding.Agent]) || file == path {
			return nil, invalid
		}
		seen[fingerprint] = true
		v.keys[binding.ScheduleKeyID] = scheduleKeyFile{path: file, fingerprint: fingerprint}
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
		if secret, ok := ReadScheduleKeyFile(file.path, v.gid); !ok || ScheduleSecretFingerprint(secret) != file.fingerprint {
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
	secret, ok := ReadScheduleKeyFile(file.path, v.gid)
	return ok && ScheduleSecretFingerprint(secret) == file.fingerprint && agentcontract.VerifyScheduleRequest(secret, path, key, digest, signature)
}
