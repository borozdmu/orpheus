package servicecredentials

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/google/uuid"
)

// ScheduleBinding is signed by the connector as part of the raw request. It is
// an assertion only; it is not authority until compared with the operator file.
type ScheduleBinding struct {
	Schema            string `json:"schema"`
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
	SessionConfigSHA256 string          `json:"session_config_sha256"`
	SessionID           uuid.UUID       `json:"session_id"`
	RunID               uuid.UUID       `json:"run_id"`
}

var schedulePolicyAgent = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
var scheduleHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

func validID(s string, v4 bool) bool {
	u, e := uuid.Parse(s)
	return e == nil && u != uuid.Nil && u.String() == s && (!v4 || u.Version() == 4)
}
func validSelector(s string) bool {
	return s != "" && len(s) <= 256 && utf8.ValidString(s) && !strings.ContainsRune(s, '\ufffd') && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n")
}
func (b ScheduleBinding) Valid() bool {
	return b.Schema == "schedule-agent-binding.v2" && validID(b.WorkspaceID, false) && validID(b.InstanceID, true) && validID(b.GenerationID, true) && b.InstanceID != b.GenerationID && schedulePolicyAgent.MatchString(b.PolicyAgent) && validID(b.DeploymentID, true) && validID(b.OperatorBindingID, true) && validID(b.InvocationID, false) && scheduleHash.MatchString(b.AssignmentDigest)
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

// ScheduleAnchorMatches reloads the administrator-provisioned anchor on every
// use. Missing, unsafe, ambiguous, or malformed files always deny authority.
func ScheduleAnchorMatches(connector, source, agent string, binding ScheduleBinding) bool {
	path := os.Getenv("ORPHEUS_SCHEDULE_BINDINGS_FILE")
	gid := os.Getenv("ORPHEUS_SCHEDULE_BINDINGS_GID")
	if !binding.Valid() || !validSelector(connector) || !validSelector(source) || !validSelector(agent) || path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || os.Geteuid() == 0 {
		return false
	}
	group, e := strconvParseGID(gid)
	if e != nil {
		return false
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, e := os.Lstat(dir)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 {
			return false
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok || sys.Uid != 0 {
			return false
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0640 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.Size() > 65536 {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != 0 || sys.Gid != group || sys.Nlink != 1 {
		return false
	}
	raw, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(raw) > 65536 {
		return false
	}
	after, e := f.Stat()
	if e != nil || !os.SameFile(st, after) || st.Size() != after.Size() || !st.ModTime().Equal(after.ModTime()) {
		return false
	}
	named, e := os.Lstat(path)
	if e != nil || !os.SameFile(st, named) {
		return false
	}
	return matchScheduleAnchor(raw, connector, source, agent, binding)
}

func matchScheduleAnchor(raw []byte, connector, source, agent string, binding ScheduleBinding) bool {
	var anchor scheduleAnchor
	if !strictObject(raw, &anchor) || anchor.Version != 1 || anchor.Bindings == nil {
		return false
	}
	seen := map[string]bool{}
	generations := map[string]bool{}
	operators := map[string]bool{}
	matched := false
	for _, entry := range anchor.Bindings {
		probe := ScheduleBinding{Schema: "schedule-agent-binding.v2", WorkspaceID: entry.WorkspaceID, InstanceID: entry.InstanceID, GenerationID: entry.GenerationID, PolicyAgent: entry.PolicyAgent, DeploymentID: entry.DeploymentID, OperatorBindingID: entry.OperatorBindingID, InvocationID: binding.InvocationID, AssignmentDigest: binding.AssignmentDigest}
		key := entry.Connector + "\x00" + entry.Source + "\x00" + entry.Agent + "\x00" + entry.WorkspaceID
		if !validSelector(entry.Connector) || !validSelector(entry.Source) || !validSelector(entry.Agent) || !probe.Valid() || seen[key] || generations[entry.GenerationID] || operators[entry.OperatorBindingID] {
			return false
		}
		seen[key] = true
		generations[entry.GenerationID] = true
		operators[entry.OperatorBindingID] = true
		if entry.Connector == connector && entry.Source == source && entry.Agent == agent && entry.WorkspaceID == binding.WorkspaceID {
			matched = probe == binding
		}
	}
	return matched
}

func strictObject(raw []byte, target any) bool {
	if !utf8.Valid(raw) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(target) != nil {
		return false
	}
	if dec.Decode(new(any)) != io.EOF {
		return false
	}
	// Duplicate keys are forbidden at every nesting level.
	dec = json.NewDecoder(bytes.NewReader(raw))
	var walk func() bool
	walk = func() bool {
		t, e := dec.Token()
		if e != nil {
			return false
		}
		d, ok := t.(json.Delim)
		if !ok {
			return true
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				k, e := dec.Token()
				s, ok := k.(string)
				if e != nil || !ok || seen[s] {
					return false
				}
				seen[s] = true
				if !walk() {
					return false
				}
			}
		case '[':
			for dec.More() {
				if !walk() {
					return false
				}
			}
		default:
			return false
		}
		_, e = dec.Token()
		return e == nil
	}
	if !walk() {
		return false
	}
	// encoding/json accepts case-insensitive struct keys. Require the exact set
	// of field names emitted by the typed representation, recursively.
	canonical, err := json.Marshal(target)
	if err != nil {
		return false
	}
	var input, expected any
	if json.Unmarshal(raw, &input) != nil || json.Unmarshal(canonical, &expected) != nil {
		return false
	}
	var sameKeys func(any, any) bool
	sameKeys = func(a, b any) bool {
		switch x := a.(type) {
		case map[string]any:
			y, ok := b.(map[string]any)
			if !ok || len(x) != len(y) {
				return false
			}
			for k, v := range x {
				w, ok := y[k]
				if !ok || !sameKeys(v, w) {
					return false
				}
			}
			return true
		case []any:
			y, ok := b.([]any)
			if !ok || len(x) != len(y) {
				return false
			}
			for i := range x {
				if !sameKeys(x[i], y[i]) {
					return false
				}
			}
			return true
		default:
			_, object := b.(map[string]any)
			_, array := b.([]any)
			return !object && !array && (a != nil) == (b != nil)
		}
	}
	return sameKeys(input, expected)
}
func strconvParseGID(s string) (uint32, error) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, errors.New("invalid gid")
	}
	var n uint64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("invalid gid")
		}
		n = n*10 + uint64(c-'0')
		if n > 1<<32-1 {
			return 0, errors.New("invalid gid")
		}
	}
	return uint32(n), nil
}
