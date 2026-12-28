package httpserver

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func TestCompletedGroupRunEnvelope(t *testing.T) {
	reqID, challenge := uuid.NewString(), strings.Repeat("a", 64)
	group := store.CompletedGroupRun{NewSession: true, Services: [1]string{"kord"}, SessionConfigSHA256: strings.Repeat("c", 64), SandboxIDSHA256: strings.Repeat("d", 64)}
	var snapshot store.CompletedScheduleSnapshot
	snapshot.Completion.Schema = "schedule-completion.v1"
	original, err := json.Marshal(snapshot.Completion)
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC()
	for _, evidence := range []*store.CompletedGroupRun{nil, &group} {
		w := httptest.NewRecorder()
		snapshot.GroupRun = evidence
		writeCompletedAuthority(t.Context(), w, testAuthorityResponseKey, reqID, challenge, observed, snapshot)
		raw := w.Body.Bytes()
		mac := func(data []byte) string {
			return hex.EncodeToString(runAuthorityMAC(testAuthorityResponseKey, "orpheus.run-authority.completed.response.v1\n", data))
		}
		if w.Code != 200 || w.Header().Get(runAuthorityResponseMAC) != mac(raw) {
			t.Fatal("invalid signed response")
		}
		var body map[string]json.RawMessage
		if json.Unmarshal(raw, &body) != nil || !bytes.Equal(body["completion"], original) || string(body["schema"]) != `"schedule_completion_response.v1"` {
			t.Fatal("changed completion")
		}
		if evidence == nil {
			if len(body) != 6 || body["group_run"] != nil {
				t.Fatal("legacy response changed")
			}
			continue
		}
		expected := `{"new_session":true,"services":["kord"],"session_config_sha256":"` + group.SessionConfigSHA256 + `","sandbox_id_sha256":"` + group.SandboxIDSHA256 + `"}`
		if len(body) != 7 || string(body["group_run"]) != expected || mac(bytes.Replace(raw, []byte("kord"), []byte("other"), 1)) == mac(raw) {
			t.Fatal("invalid group evidence")
		}
	}
	req := map[string]any{"schema": "schedule_completion_request.v1", "request_id": reqID, "challenge": challenge, "workspace_id": uuid.NewString(), "schedule_id": uuid.NewString(), "occurrence_id": uuid.NewString(), "session_id": uuid.NewString(), "run_id": uuid.NewString(), "result_sha256": strings.Repeat("e", 64)}
	for _, ok := range []bool{true, false} {
		if !ok {
			req["group_run"] = group
		}
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, accepted := completedAuthorityRequest(raw); accepted != ok {
			t.Fatal("unexpected request acceptance")
		}
	}
}
