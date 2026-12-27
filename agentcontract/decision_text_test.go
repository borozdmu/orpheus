package agentcontract

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestDecisionText(t *testing.T) {
	id := uuid.New()
	for word, want := range map[string]string{"да": "accept", "нет": "decline"} {
		s := word + " " + id.String()
		got, choice, ok := ParseDecisionText(s)
		if !ok || got != id || choice != want || !strings.Contains(DecisionInstructions(id), s) {
			t.Fatal("wrong choice")
		}
	}
	for _, s := range []string{"да", "да 42", "нет " + uuid.Nil.String(), "я говорю да " + id.String(), "да " + id.String() + " нет", "да " + id.String()[:8]} {
		if _, _, ok := ParseDecisionText(s); ok {
			t.Fatal("unexpected confirmation")
		}
	}
}
