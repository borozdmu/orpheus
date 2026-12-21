// Package schedulewire defines an offline, unauthenticated data format.
// A decoded value is never authority, permission, a route proof, or a nonce fence.
package schedulewire

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/store"
)

const MaxBytes = 1 << 20
const timeLayout = "2006-01-02T15:04:05.000000Z"

var errInvalid = errors.New("invalid schedule snapshot")
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

type Subject struct {
	Namespace   string  `json:"namespace"`
	ID          string  `json:"id"`
	PrincipalID string  `json:"principal_id"`
	BotID       *string `json:"bot_id"`
}
type Group struct {
	Instance string `json:"instance"`
	TeamID   string `json:"team_id"`
	Revision string `json:"revision"`
}
type Audience struct {
	Kind        string  `json:"kind"`
	Instance    string  `json:"instance"`
	ChannelID   string  `json:"channel_id"`
	ChannelType string  `json:"channel_type"`
	Complete    bool    `json:"complete"`
	Groups      []Group `json:"groups"`
}
type Side struct {
	Actor    Subject   `json:"actor"`
	Audience Audience  `json:"audience"`
	Readers  []Subject `json:"readers"`
}
type Snapshot struct {
	Schema           string `json:"schema"`
	RequestID        string `json:"request_id"`
	Challenge        string `json:"challenge"`
	Purpose          string `json:"purpose"`
	InvocationID     string `json:"invocation_id"`
	CredentialID     string `json:"credential_id"`
	AssignmentDigest string `json:"assignment_digest"`
	Agent            string `json:"agent"`
	SessionProfile   string `json:"session_profile"`
	LocalRetained    bool   `json:"local_retained"`
	Kind             string `json:"kind"`
	Delivery         Side   `json:"delivery"`
	Policy           Side   `json:"policy"`
	ObservedAt       string `json:"observed_at"`
	ExpiresAt        string `json:"expires_at"`
}

// Unattested is syntactically checked data, not evidence from Core.
type Unattested struct{ snapshot Snapshot }

// Snapshot returns the decoded value. It contains personal IDs: never log it.
func (u Unattested) Snapshot() Snapshot { return u.snapshot }

// Expectations must be generated and retained by the trusted caller, not the model.
type Expectations struct {
	RequestID        string
	Challenge        [32]byte
	InvocationID     string
	CredentialID     string
	AssignmentDigest string
	Now              time.Time
}

// Best-effort formatting only: exported fields, aliases, JSON, reflection and
// memory dumps can still expose PII. Never log or expose these values.
func (Subject) String() string        { return "[redacted schedule subject]" }
func (Subject) GoString() string      { return "[redacted schedule subject]" }
func (Group) String() string          { return "[redacted schedule group]" }
func (Group) GoString() string        { return "[redacted schedule group]" }
func (Audience) String() string       { return "[redacted schedule audience]" }
func (Audience) GoString() string     { return "[redacted schedule audience]" }
func (Side) String() string           { return "[redacted schedule side]" }
func (Side) GoString() string         { return "[redacted schedule side]" }
func (Snapshot) String() string       { return "[redacted schedule snapshot]" }
func (Snapshot) GoString() string     { return "[redacted schedule snapshot]" }
func (Unattested) String() string     { return "[redacted unattested snapshot]" }
func (Unattested) GoString() string   { return "[redacted unattested snapshot]" }
func (Expectations) String() string   { return "[redacted schedule expectations]" }
func (Expectations) GoString() string { return "[redacted schedule expectations]" }

func validUUID(s string) bool {
	u, e := uuid.Parse(s)
	return e == nil && u != uuid.Nil && u.String() == s
}
func text(s string) bool { return boundedText(s, 128) }

func nativeAudienceSelector(s string) bool {
	return boundedText(s, 256) && utf8.RuneCountInString(s) <= 128
}

func boundedText(s string, maxBytes int) bool {
	if s == "" || len(s) > maxBytes || strings.TrimSpace(s) != s || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}
func principal(s string) bool {
	n, e := strconv.ParseInt(s, 10, 64)
	return e == nil && n > 0 && strconv.FormatInt(n, 10) == s
}
func (s Subject) valid(actor bool) bool {
	return text(s.Namespace) && text(s.ID) && principal(s.PrincipalID) && (s.BotID == nil || (!actor && principal(*s.BotID)))
}
func (a Audience) valid() bool {
	if !a.Complete || !nativeAudienceSelector(a.Instance) || !nativeAudienceSelector(a.ChannelID) || len(a.Groups) > 1000 || a.Groups == nil {
		return false
	}
	switch a.Kind {
	case "exact":
		if len(a.Groups) != 0 || !contains([]string{"P", "D", "G", "telegram-managed", "telegram-private", "skillum-private"}, a.ChannelType) {
			return false
		}
	case "team-current":
		if a.ChannelType != "O" || len(a.Groups) == 0 {
			return false
		}
	default:
		return false
	}
	seen := map[string]bool{}
	for _, g := range a.Groups {
		key := g.Instance + "\x00" + g.TeamID
		if !text(g.Instance) || !text(g.TeamID) || !text(g.Revision) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}
func contains(a []string, s string) bool {
	return slices.Contains(a, s)
}
func (s Side) valid() bool {
	if !s.Actor.valid(true) || !s.Audience.valid() || len(s.Readers) == 0 || len(s.Readers) > 1000 {
		return false
	}
	identities := map[string]bool{}
	principals := map[string]bool{}
	actor := false
	for _, r := range s.Readers {
		k := r.Namespace + "\x00" + r.ID
		if !r.valid(false) || identities[k] || principals[r.PrincipalID] {
			return false
		}
		identities[k] = true
		principals[r.PrincipalID] = true
		if r.Namespace == s.Actor.Namespace && r.ID == s.Actor.ID && r.PrincipalID == s.Actor.PrincipalID && r.BotID == nil {
			actor = true
		}
	}
	return actor
}
func parseTime(s string) (time.Time, error) {
	t, e := time.Parse(timeLayout, s)
	if e != nil || t.Year() < 1000 || t.UTC().Format(timeLayout) != s {
		return time.Time{}, errInvalid
	}
	return t, nil
}
func (s Snapshot) valid() bool {
	if s.Schema != "schedule_assignment.v1" || s.Purpose != "schedule_assignment" || !validUUID(s.RequestID) || !validUUID(s.InvocationID) || !validUUID(s.CredentialID) || !digestPattern.MatchString(s.Challenge) || s.Challenge == strings.Repeat("0", 64) || !digestPattern.MatchString(s.AssignmentDigest) || !agentcontract.ValidPolicyAgent(s.Agent) || !boundedText(s.SessionProfile, 256) || !contains([]string{"ordinary", "private_group"}, s.Kind) || !s.Delivery.valid() || !s.Policy.valid() {
		return false
	}
	start, e1 := parseTime(s.ObservedAt)
	end, e2 := parseTime(s.ExpiresAt)
	return e1 == nil && e2 == nil && end.After(start) && end.Sub(start) <= time.Minute
}

// validUnicodeEscapes rejects lone UTF-16 surrogates rather than letting
// encoding/json silently replace them. Backslash escapes are consumed as pairs,
// so a literal "\\\\u..." is never confused with a Unicode escape.
func validUnicodeEscapes(raw []byte) bool {
	inString := false
	for i := 0; i < len(raw); i++ {
		if !inString {
			if raw[i] == '"' {
				inString = true
			}
			continue
		}
		if raw[i] == '"' {
			inString = false
			continue
		}
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return false
		}
		if raw[i] != 'u' {
			continue // The JSON parser checks which ordinary escapes are valid.
		}
		if i+4 >= len(raw) {
			return false
		}
		value, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if value >= 0xdc00 && value <= 0xdfff {
			return false
		}
		if value >= 0xd800 && value <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return !inString
}

// Decode rejects non-canonical keys, missing and duplicate keys, aliases, wrong types,
// malformed UTF-8 and unknown fields. Its result has not been authenticated.
func Decode(raw []byte) (Unattested, error) {
	if len(raw) == 0 || len(raw) > MaxBytes || !utf8.Valid(raw) || !validUnicodeEscapes(raw) {
		return Unattested{}, errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	v, e := value(d, 0)
	if e != nil {
		return Unattested{}, errInvalid
	}
	if _, e = d.Token(); !errors.Is(e, io.EOF) {
		return Unattested{}, errInvalid
	}
	if !shape(v) {
		return Unattested{}, errInvalid
	}
	var s Snapshot
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(&s); e != nil || !s.valid() {
		return Unattested{}, errInvalid
	}
	return Unattested{snapshot: s}, nil
}
func value(d *json.Decoder, depth int) (any, error) {
	if depth > 16 {
		return nil, errInvalid
	}
	t, e := d.Token()
	if e != nil {
		return nil, e
	}
	if x, ok := t.(json.Delim); ok {
		switch x {
		case '{':
			m := map[string]any{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return nil, e
				}
				key, ok := k.(string)
				if !ok {
					return nil, errInvalid
				}
				if _, exists := m[key]; exists {
					return nil, errInvalid
				}
				v, e := value(d, depth+1)
				if e != nil {
					return nil, e
				}
				m[key] = v
			}
			_, e = d.Token()
			return m, e
		case '[':
			// Preserve an empty JSON array when v2 is re-encoded for v1
			// structural validation; a nil slice would become JSON null.
			a := make([]any, 0)
			for d.More() {
				v, e := value(d, depth+1)
				if e != nil {
					return nil, e
				}
				a = append(a, v)
				if len(a) > 1000 {
					return nil, errInvalid
				}
			}
			_, e = d.Token()
			return a, e
		default:
			return nil, errInvalid
		}
	}
	return t, nil
}
func keys(v any, ks ...string) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != len(ks) {
		return nil, false
	}
	for _, k := range ks {
		if _, ok = m[k]; !ok {
			return nil, false
		}
	}
	return m, true
}
func shape(v any) bool {
	m, ok := keys(v, "schema", "request_id", "challenge", "purpose", "invocation_id", "credential_id", "assignment_digest", "agent", "session_profile", "local_retained", "kind", "delivery", "policy", "observed_at", "expires_at")
	if !ok {
		return false
	}
	if _, ok = m["local_retained"].(bool); !ok {
		return false
	}
	return shapeSide(m["delivery"]) && shapeSide(m["policy"])
}
func shapeSubject(v any) bool {
	_, ok := keys(v, "namespace", "id", "principal_id", "bot_id")
	return ok
}
func shapeSide(v any) bool {
	s, ok := keys(v, "actor", "audience", "readers")
	if !ok || !shapeSubject(s["actor"]) {
		return false
	}
	a, ok := keys(s["audience"], "kind", "instance", "channel_id", "channel_type", "complete", "groups")
	if !ok {
		return false
	}
	gs, ok := a["groups"].([]any)
	if !ok && a["groups"] != nil {
		return false
	}
	if a["groups"] == nil {
		return false
	}
	for _, g := range gs {
		if _, ok = keys(g, "instance", "team_id", "revision"); !ok {
			return false
		}
	}
	rs, ok := s["readers"].([]any)
	if !ok {
		return false
	}
	for _, r := range rs {
		if !shapeSubject(r) {
			return false
		}
	}
	return true
}

// Correlate checks exact request and the validity window, but does not authenticate
// a sender or consume a nonce. The caller must implement both before any action.
func (u Unattested) Correlate(e Expectations) error {
	s := u.snapshot
	start, _ := parseTime(s.ObservedAt)
	end, _ := parseTime(s.ExpiresAt)
	if !validUUID(e.RequestID) || !validUUID(e.InvocationID) || !validUUID(e.CredentialID) || e.Challenge == [32]byte{} || !digestPattern.MatchString(e.AssignmentDigest) || s.RequestID != e.RequestID || s.InvocationID != e.InvocationID || s.CredentialID != e.CredentialID || s.AssignmentDigest != e.AssignmentDigest || s.Challenge != hex.EncodeToString(e.Challenge[:]) || e.Now.IsZero() || start.After(e.Now.Add(5*time.Second)) || !e.Now.Before(end) {
		return errInvalid
	}
	return nil
}

// FromLocalSnapshot copies only explicitly listed fields. It performs no IO and
// must only receive a snapshot produced by the Core store; it is not authorization.
func FromLocalSnapshot(v store.LocalScheduleAssignmentSnapshot) (Snapshot, error) {
	convert := func(s store.ScheduleSide) Side {
		a := Audience{Kind: s.Audience.Kind, Instance: s.Audience.Instance, ChannelID: s.Audience.ChannelID, ChannelType: s.Audience.ChannelType, Complete: s.Audience.Complete, Groups: make([]Group, 0, len(s.Audience.Groups))}
		for _, g := range s.Audience.Groups {
			a.Groups = append(a.Groups, Group{g.Instance, g.TeamID, g.Revision})
		}
		sub := func(p store.ScheduleSubject) Subject { return Subject{p.Namespace, p.ID, p.PrincipalID, p.BotID} }
		r := make([]Subject, 0, len(s.Readers))
		for _, p := range s.Readers {
			r = append(r, sub(p))
		}
		return Side{Actor: sub(s.Actor), Audience: a, Readers: r}
	}
	if v.Schema != "local_schedule_snapshot.v1" || v.Purpose != store.LocalScheduleAssignmentSnapshotPurpose {
		return Snapshot{}, errInvalid
	}
	s := Snapshot{Schema: "schedule_assignment.v1", RequestID: v.RequestID.String(), Challenge: hex.EncodeToString(v.Challenge[:]), Purpose: v.Purpose, InvocationID: v.InvocationID.String(), CredentialID: v.CredentialID, AssignmentDigest: v.AssignmentDigest, Agent: v.Agent, SessionProfile: v.SessionProfile, LocalRetained: v.LocalRetained, Kind: v.Kind, Delivery: convert(v.Delivery), Policy: convert(v.Policy), ObservedAt: v.ObservedAt.UTC().Truncate(time.Microsecond).Format(timeLayout), ExpiresAt: v.ExpiresAt.UTC().Truncate(time.Microsecond).Format(timeLayout)}
	if !s.valid() {
		return Snapshot{}, errInvalid
	}
	return s, nil
}

// Encode serializes the explicit projection only; it confers no authenticity.
func Encode(s Snapshot) ([]byte, error) {
	if !s.valid() {
		return nil, errInvalid
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > MaxBytes {
		return nil, errInvalid
	}
	if _, e = Decode(raw); e != nil {
		return nil, fmt.Errorf("invalid schedule snapshot")
	}
	return raw, nil
}
