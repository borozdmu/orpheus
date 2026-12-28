package httpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func TestCounselSignedSession(t *testing.T) {
	raw, err := os.ReadFile("../../agentcontract/testdata/mattermost_reply.json")
	var tasks []agentcontract.Assignment
	if err != nil || json.Unmarshal(raw, &tasks) != nil || len(tasks) != 2 {
		t.Fatal("fixtures")
	}
	for _, task := range tasks {
		t.Run(task.MattermostReply.Mode, func(t *testing.T) {
			key := strings.Repeat("x", 40)
			task.Confirmation.ObservedAt = time.Now().UTC()
			if task.Seal(key) != nil {
				t.Fatal("seal")
			}
			assignment, _ := json.Marshal(task)
			profile := servicecredentials.Config{Protocol: agentcontract.Version, SecretEnv: "ISSUER", Endpoint: "https://issuer.invalid/issue", TokenFile: "~/.kord/run.token", AudienceConnectors: map[string]servicecredentials.AudienceConnector{"mattermost/" + task.Delivery.Source: {Endpoint: "https://receiver.invalid/witness", SecretEnv: "CONNECTOR"}}}
			db := &store.Store{Settings: config.DefaultSettings(), Profiles: config.Profiles{Services: map[string]config.Service{"kord": {AssignmentProvider: &profile}}}}
			db.CredentialClient.LookupSecret = func(name string) string {
				if name == "CONNECTOR" {
					return key
				}
				return ""
			}
			db.Settings.PublicAPIKeys = []string{"fictional-client"}
			h, err := Handler(db, t.Context())
			if err != nil {
				t.Fatal(err)
			}
			s := Server{Store: db}
			path := "/api/v1/sessions"
			id := uuid.New()
			access := &session.AccessContext{Subject: session.AccessSubject{Namespace: task.Author.Namespace, ID: task.Author.ID}, ScopeContext: task.ProviderContext, Assignment: new(json.RawMessage(assignment)), InvocationID: task.InvocationID, ContextObservedAt: task.Confirmation.ObservedAt}
			r := task.MattermostReply
			services := []string{}
			if r.Mode == "author_dm" {
				services = []string{"kord"}
			}
			m := session.TextMessage{ExternalKey: new("mm:v1:" + task.Delivery.Source + ":" + r.OriginThread + ":" + r.OriginMessage), Text: task.Text}
			c := session.CreateSession{Namespace: new("mattermost/" + agentcontract.CounselWorkflow), ExternalKey: new(task.Delivery.Source + ":channel:" + r.OriginChat + ":thread:" + r.OriginThread), AccessContext: access, Messages: []session.TextMessage{m}, Configuration: session.ConfigurationInput{Agent: session.AgentInput{Profile: "fictional"}, Sandbox: session.SandboxInput{Template: "isolated", Env: map[string]string{}, EnvFrom: []string{}, Services: services}, Limits: session.Limits{RunTimeoutSeconds: 600}}}
			submit := func() (*http.Request, context.Context) {
				raw, _ := json.Marshal(c)
				req, _ := http.NewRequest("POST", path, bytes.NewReader(raw))
				req.Header.Set("Authorization", "Bearer fictional-client")
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Idempotency-Key", id.String())
				if agentcontract.SignAssignmentRequest(req, key) != nil {
					t.Fatal("sign session")
				}
				return req, context.WithValue(t.Context(), reportBodyDigestKey{}, sha256.Sum256(raw))
			}
			req, ctx := submit()
			sig := req.Header.Get(agentcontract.AssignmentRequestHeader)
			if retained, err := s.verifyAssignmentEnvelope(ctx, access, id, path, &sig, nil); err != nil || retained {
				t.Fatal("wrong envelope authority", err)
			}
			if _, err := s.verifyAssignmentEnvelope(ctx, access, uuid.New(), path, &sig, nil); err == nil {
				t.Fatal("other key")
			}
			if _, err := s.verifyAssignmentEnvelope(ctx, access, id, path+"/runs", &sig, nil); err == nil {
				t.Fatal("other path")
			}
			expect := func(req *http.Request, code string) {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != 403 || !strings.Contains(w.Body.String(), code) {
					t.Fatalf("expected %s, got %d %s", code, w.Code, w.Body.String())
				}
			}
			req.Header.Del(agentcontract.AssignmentRequestHeader)
			expect(req, "assignment_request_unconfirmed")
			c.AllowMultipleRuns = true
			req, _ = submit()
			req.Header.Set(agentcontract.AssignmentRequestHeader, sig)
			expect(req, "assignment_request_unconfirmed")
			req, _ = submit()
			expect(req, "mattermost_reply_unconfirmed")
		})
	}
}
