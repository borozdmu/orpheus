package agentcontract

import (
	"strings"
	"testing"
)

func TestValidPolicyAgentExactNativeLimits(t *testing.T) {
	for _, good := range []string{"mark", "Проект α", "e\u0301", "é", "工程", "emoji😀", strings.Repeat("α", 128)} {
		if !ValidPolicyAgent(good) {
			t.Fatalf("valid native identifier rejected: %q", good)
		}
	}
	for _, bad := range []string{"", "\u00a0Agent", "Agent\u3000", "Ag\x00ent", "Ag\nent", "\xff", strings.Repeat("A", 129), strings.Repeat("字", 86)} {
		if ValidPolicyAgent(bad) {
			t.Fatalf("invalid native identifier accepted: %q", bad)
		}
	}
	if _, err := DecodeScheduleAssignment([]byte(`{"agent":"\ud800"}`)); err == nil {
		t.Fatal("malformed surrogate was accepted")
	}
}
