package agentcontract

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestScheduleRequestSignatureIndependent(t *testing.T) {
	secret := strings.Repeat("s", 40)
	key := uuid.New()
	payload := []byte(`{"schedule_agent_binding":{"schema":"schedule-agent-binding.v2"}}`)
	request, err := http.NewRequest(http.MethodPost, "https://core.invalid/api/v1/sessions", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Idempotency-Key", key.String())
	if err := SignScheduleRequest(request, secret); err != nil {
		t.Fatal(err)
	}
	signature := request.Header.Get(ScheduleRequestHeader)
	digest := sha256.Sum256(payload)
	if !VerifyScheduleRequest(secret, request.URL.Path, key, digest, signature) {
		t.Fatal("signature rejected")
	}
	if VerifyAssignmentRequest(secret, request.URL.Path, key, digest, signature) {
		t.Fatal("schedule signature accepted as retained authority")
	}
	if VerifyScheduleRequest(secret, request.URL.Path, uuid.New(), digest, signature) || VerifyScheduleRequest(secret, "/api/v1/sessions/"+uuid.NewString()+"/runs", key, digest, signature) || VerifyScheduleRequest(secret, request.URL.Path, key, sha256.Sum256([]byte("other")), signature) {
		t.Fatal("signature not bound to key, route and body")
	}
	if err := SignAssignmentRequest(request, secret); err != nil {
		t.Fatal(err)
	}
	if VerifyScheduleRequest(secret, request.URL.Path, key, digest, request.Header.Get(AssignmentRequestHeader)) {
		t.Fatal("retained signature accepted as schedule authority")
	}
}
