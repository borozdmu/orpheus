package httpserver

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestScheduledOccurrenceUsesProfileRoleAndModel(t *testing.T) {
	allowed := OccurrenceEnrollment{ScheduleID: uuid.NewString(), Profile: "default", Template: "codex"}
	body := `{"namespace":"schedule","external_key":"` + allowed.ScheduleID + `","configuration":{"agent":{"profile":"default"},"sandbox":{"template":"codex"}},"messages":[{"text":"ordinary user task"}]}`
	a, ok := occurrenceAdmissionInput([]byte(body), "/api/v1/sessions", uuid.New(), allowed)
	if !ok || a.Create.Configuration.Limits.RunTimeoutSeconds != defaultCreateSessionInput().Configuration.Limits.RunTimeoutSeconds || a.Create.Messages[0].Text != "ordinary user task" {
		t.Fatal("implicit Core timeout or freely chosen task prompt was lost")
	}
	for _, field := range []string{`"model":"other-model"`, `"instructions":"other role"`} {
		bad := strings.Replace(body, `"profile":"default"`, `"profile":"default",`+field, 1)
		if _, ok := occurrenceAdmissionInput([]byte(bad), "/api/v1/sessions", uuid.New(), allowed); ok {
			t.Fatal("explicit operator override was accepted")
		}
	}
}
