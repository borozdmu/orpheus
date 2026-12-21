package agentcontract

import (
	jsonv2 "encoding/json/v2"
	"strings"
	"unicode/utf8"
)

// ValidPolicyAgent is the exact intersection of the native Provider and Core
// corporate identifier bounds. It is not a display label or an opaque ACL
// key. Never case-fold, normalize, truncate or derive it from a caller hint.
func ValidPolicyAgent(value string) bool {
	return 0 < len(value) && len(value) <= 256 && utf8.ValidString(value) &&
		utf8.RuneCountInString(value) <= 128 && strings.TrimSpace(value) == value &&
		!strings.ContainsFunc(value, func(r rune) bool { return r < 32 })
}

// DecodeScheduleAssignment keeps the existing corporate assignment API
// unchanged. Schedule authority cannot accept a malformed Unicode escape as a
// replacement character or silently collapse duplicate or unknown fields.
func DecodeScheduleAssignment(raw []byte) (Assignment, error) {
	var a Assignment
	if err := jsonv2.Unmarshal(raw, &a, jsonv2.RejectUnknownMembers(true)); err != nil {
		return Assignment{}, err
	}
	return a, a.Validate()
}
