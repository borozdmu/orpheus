package httpserver

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func completedAuthorityRequest(raw []byte) (store.CompletedScheduleRequest, string, string, bool) {
	var out store.CompletedScheduleRequest
	var body map[string]string
	if validateJSON(raw) != nil || json.Unmarshal(raw, &body) != nil || len(body) != 9 || body["schema"] != "schedule_completion_request.v1" {
		return out, "", "", false
	}
	parse := func(key string) uuid.UUID {
		id, err := uuid.Parse(body[key])
		if err != nil || id.String() != body[key] {
			return uuid.Nil
		}
		return id
	}
	requestID, workspace, schedule, occurrence := parse("request_id"), parse("workspace_id"), parse("schedule_id"), parse("occurrence_id")
	out.SessionID, out.RunID = parse("session_id"), parse("run_id")
	out.WorkspaceID, out.ScheduleID, out.OccurrenceID = body["workspace_id"], body["schedule_id"], body["occurrence_id"]
	out.ResultSHA256 = body["result_sha256"]
	challenge, valid := runAuthorityHex(body["challenge"])
	_, digestOK := runAuthorityHex(out.ResultSHA256)
	return out, body["request_id"], body["challenge"], requestID.Version() == 4 && requestID.Variant() == uuid.RFC4122 && workspace != uuid.Nil && schedule != uuid.Nil && occurrence != uuid.Nil && out.SessionID != uuid.Nil && out.RunID != uuid.Nil && valid && challenge != [32]byte{} && digestOK
}

func serveCompletedAuthority(w http.ResponseWriter, r *http.Request, s *store.Store, responseKey [32]byte, raw []byte) {
	req, requestID, challenge, ok := completedAuthorityRequest(raw)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if s.Pool == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	observed := time.Now().UTC()
	snapshot, err := s.SnapshotCompletedSchedule(ctx, req)
	if err != nil {
		var problem *session.APIError
		if errors.As(err, &problem) && problem.Status == http.StatusForbidden {
			w.WriteHeader(http.StatusForbidden)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	writeCompletedAuthority(ctx, w, responseKey, requestID, challenge, observed, snapshot)
}

func writeCompletedAuthority(ctx context.Context, w http.ResponseWriter, responseKey [32]byte, requestID, challenge string, observed time.Time, snapshot store.CompletedScheduleSnapshot) {
	body, err := json.Marshal(struct {
		Schema     string                                `json:"schema"`
		RequestID  string                                `json:"request_id"`
		Challenge  string                                `json:"challenge"`
		Completion servicecredentials.ScheduleCompletion `json:"completion"`
		GroupRun   *store.CompletedGroupRun              `json:"group_run,omitempty"`
		ObservedAt string                                `json:"observed_at"`
		ExpiresAt  string                                `json:"expires_at"`
	}{"schedule_completion_response.v1", requestID, challenge, snapshot.Completion, snapshot.GroupRun, observed.Format(store.ScheduleCompletionTimeLayout), observed.Add(30 * time.Second).Format(store.ScheduleCompletionTimeLayout)})
	if err != nil || ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set(runAuthorityResponseMAC, hex.EncodeToString(runAuthorityMAC(responseKey, "orpheus.run-authority.completed.response.v1\n", body)))
	_, _ = w.Write(body)
}
