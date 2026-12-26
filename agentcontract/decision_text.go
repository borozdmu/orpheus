package agentcontract

import (
	"strings"

	"github.com/google/uuid"
)

// Use the complete question ID. No short-code registry or ambiguous prefix.
// The connector separately verifies the sender, route, prompt and active run.
func DecisionInstructions(id uuid.UUID) string {
	return "Ответьте «да " + id.String() + "» или «нет " + id.String() + "»."
}

func ParseDecisionText(text string) (uuid.UUID, string, bool) {
	word, raw, ok := strings.Cut(strings.TrimSpace(text), " ")
	id, err := uuid.Parse(raw)
	if !ok || err != nil || id == uuid.Nil || raw != id.String() {
		return uuid.Nil, "", false
	}
	switch strings.ToLower(word) {
	case "да":
		return id, "accept", true
	case "нет":
		return id, "decline", true
	}
	return uuid.Nil, "", false
}
