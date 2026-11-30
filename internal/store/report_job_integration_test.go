//go:build integration

package store

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

func TestReportStageRequiresSignedTaskAndAcceptedPredecessor(t *testing.T) {
	s, base, _, _, _ := protectedFixture(t)
	key := strings.Repeat("t", 40)
	t.Setenv("REPORT_OWNER", key)
	var issues, closes atomic.Int32
	var dropIssue, wrongAck atomic.Bool
	mux := http.NewServeMux()
	var full, stage atomic.Int32
	mux.Handle("/owner", agentcontract.ReportStageHandler(func() string { return key }, func(context.Context, agentcontract.Assignment) error { full.Add(1); return nil }, func(context.Context, agentcontract.Assignment) error { stage.Add(1); return nil }))
	mux.HandleFunc("/issuer", func(w http.ResponseWriter, req *http.Request) {
		var in map[string]json.RawMessage
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
			t.Error(err)
			return
		}
		switch string(in["operation"]) {
		case `"issue_assignment"`:
			if string(in["selected_services"]) != `["kord"]` {
				t.Error("report issue lost the configured run service selection")
			}
			var descriptor map[string]json.RawMessage
			if err := json.Unmarshal(in["report_job"], &descriptor); err != nil || len(descriptor) != 3 || descriptor["job_id"] == nil || descriptor["previous_invocation_id"] == nil || descriptor["binding_sha256"] == nil {
				t.Error("invalid report authority descriptor", err)
			}
			issues.Add(1)
			if dropIssue.Load() {
				http.Error(w, "retry", http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(servicecredentials.Grant{CredentialID: uuid.NewString(), AccessToken: "synthetic-receipt", ScopeKey: "same-original-scope", ExpiresAt: time.Now().Add(290 * time.Second), RunExpiresAt: time.Now().Add(1100 * time.Second)})
		case `"close_report_job"`:
			closes.Add(1)
			delete(in, "operation")
			delete(in, "service")
			delete(in, "previous_invocation_id")
			if wrongAck.Load() {
				in["request_id"], _ = json.Marshal(uuid.New())
			}
			in["closed"] = json.RawMessage("true")
			_ = json.NewEncoder(w).Encode(in)
		default:
			t.Error("unexpected issuer call")
		}
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	s.CredentialClient.HTTP = server.Client()
	cfg := s.Profiles.Services["kord"].Provider
	cfg.ProjectServices = []string{"kord"}
	cfg.Protocol, cfg.Endpoint, cfg.ContextFields = agentcontract.Version, server.URL+"/issuer", nil
	cfg.AudienceConnectors = map[string]servicecredentials.AudienceConnector{"mattermost/test": {Endpoint: server.URL + "/owner", SecretEnv: "REPORT_OWNER"}}
	p := agentcontract.Principal{Namespace: "mm", ID: "owner", PrincipalID: "42"}
	actor := session.AccessSubject{Namespace: p.Namespace, ID: p.ID}
	job := agentcontract.ReportJob{JobID: uuid.New(), BindingSHA256: strings.Repeat("a", 64), InputSHA256: agentcontract.ReportInputSHA256("Hello")}
	first := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: "mark", Author: p, Readers: []agentcontract.Principal{p},
		Delivery: agentcontract.Route{Connector: "mattermost", Source: "test", Chat: "room", Thread: "root", Message: "request"}, Audience: agentcontract.Audience{Kind: "exact", Instance: "test", ChannelID: "room", ChannelType: "P", Complete: true},
		Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC()}, ReportJob: &job}
	admit := func(a agentcontract.Assignment, text string) (session.Acceptance, error) {
		if err := a.Seal(key); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		req := base
		req.Key = uuid.New()
		create := *req.Create
		create.AllowMultipleRuns = false
		req.Create = &create
		create.Messages = []session.TextMessage{{Text: text}}
		create.AccessContext = &session.AccessContext{Assignment: new(json.RawMessage(raw)), InvocationID: a.InvocationID, Subject: actor, AllowedInputSubjects: []session.AccessSubject{actor}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: a.Confirmation.ObservedAt}
		return s.Accept(t.Context(), req)
	}
	accepted, err := admit(first, "Hello")
	if err != nil {
		t.Fatal(err)
	}
	continued := first
	continued.InvocationID = uuid.New()
	j := job
	j.PreviousInvocationID = new(first.InvocationID)
	continued.ReportJob = &j
	_, err = admit(continued, "Hello")
	requireCode(t, err, "report_job_unconfirmed")
	if err = s.Mutate(t.Context(), accepted.SessionID, false, func(tx pgx.Tx, r *SessionRecord) error {
		run, err := GetRun(t.Context(), tx, r.ID, accepted.RunID)
		if err != nil {
			return err
		}
		run.Status = session.Running
		return PublishRun(t.Context(), tx, r, &run)
	}); err != nil {
		t.Fatal(err)
	}
	_, err = s.Accept(t.Context(), Admission{Key: uuid.New(), SessionID: accepted.SessionID, RunID: accepted.RunID, Messages: []session.TextMessage{{Text: "other task"}}, InputSubjects: []session.AccessSubject{actor}})
	requireCode(t, err, "report_job_input_denied")
	if err = s.Mutate(t.Context(), accepted.SessionID, false, func(tx pgx.Tx, r *SessionRecord) error {
		run, err := GetRun(t.Context(), tx, r.ID, accepted.RunID)
		if err != nil {
			return err
		}
		return Finish(t.Context(), tx, r, &run, session.Completed, nil, nil)
	}); err != nil {
		t.Fatal(err)
	}
	if err = db.New(s.Pool).MarkCredentialsRevoked(t.Context(), accepted.RunID); err != nil {
		t.Fatal(err)
	}
	wrong := continued
	wrong.Delivery.Thread = "other"
	_, err = admit(wrong, "Hello")
	requireCode(t, err, "report_job_unconfirmed")
	_, err = admit(continued, "a different instruction")
	requireCode(t, err, "report_job_unconfirmed")
	if _, err = admit(continued, "Hello"); err != nil {
		t.Fatal("continuation from completed retired stage", err)
	}
	if issues.Load() != 2 || full.Load() != 1 || stage.Load() != 1 {
		t.Fatalf("unexpected issued stages: %d", issues.Load())
	}
	r := agentcontract.NewReportJobClose(uuid.New(), continued, "delivered")
	if err = r.Seal(key); err != nil {
		t.Fatal(err)
	}
	if err = s.CloseReportJob(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	r.Outcome = "cancelled"
	requireCode(t, s.CloseReportJob(t.Context(), r), "report_job_unconfirmed")
	orphan := first
	orphan.InvocationID = uuid.New()
	orphanJob := job
	orphanJob.JobID = uuid.New()
	orphan.ReportJob = &orphanJob
	dropIssue.Store(true)
	if _, err = admit(orphan, "Hello"); err == nil {
		t.Fatal("issuer failure accepted")
	}
	r = agentcontract.NewReportJobClose(uuid.New(), orphan, "delivered")
	if err = r.Seal(key); err != nil {
		t.Fatal(err)
	}
	requireCode(t, s.CloseReportJob(t.Context(), r), "report_job_unconfirmed")
	r.Outcome, r.RequestID = "cancelled", uuid.New()
	if err = r.Seal(key); err != nil {
		t.Fatal(err)
	}
	wrongAck.Store(true)
	requireCode(t, s.CloseReportJob(t.Context(), r), "report_job_close_unconfirmed")
	wrongAck.Store(false)
	if err = s.CloseReportJob(t.Context(), r); err != nil {
		t.Fatal("lost admission could not be cancelled", err)
	}
	if closes.Load() != 3 {
		t.Fatalf("unexpected closures: %d", closes.Load())
	}
	// The connector persisted its send, but the POST never reached Core. Closing
	// a child must retire its admitted predecessor and fence a later replay.
	earlyChild := continued
	earlyChild.InvocationID = uuid.New()
	childReceipt := agentcontract.NewReportJobClose(uuid.New(), earlyChild, "cancelled")
	if err := childReceipt.Seal(key); err != nil {
		t.Fatal(err)
	}
	if err := s.CloseReportJob(t.Context(), childReceipt); err != nil {
		t.Fatal("early child", err)
	}
	if err := s.CloseReportJob(t.Context(), childReceipt); err != nil {
		t.Fatal("early child retry", err)
	}
	dropIssue.Store(false)
	before := issues.Load()
	_, err = admit(earlyChild, "Hello")
	requireCode(t, err, "report_job_unconfirmed")
	earlyRoot := first
	earlyRoot.InvocationID = uuid.New()
	rootJob := job
	rootJob.JobID = uuid.New()
	earlyRoot.ReportJob = &rootJob
	firstCancel := agentcontract.NewReportJobClose(uuid.New(), earlyRoot, "cancelled")
	if err := firstCancel.Seal(key); err != nil {
		t.Fatal(err)
	}
	if err := s.CloseReportJob(t.Context(), firstCancel); err != nil {
		t.Fatal("early root", err)
	}
	_, err = admit(earlyRoot, "Hello")
	requireCode(t, err, "report_job_unconfirmed")
	earlyRoot.InvocationID = uuid.New()
	_, err = admit(earlyRoot, "Hello")
	requireCode(t, err, "report_job_unconfirmed")
	childReceipt.PreviousInvocationID = new(uuid.New())
	childReceipt.InvocationID = uuid.New()
	if err := childReceipt.Seal(key); err != nil {
		t.Fatal(err)
	}
	requireCode(t, s.CloseReportJob(t.Context(), childReceipt), "report_job_unconfirmed")
	if issues.Load() != before || closes.Load() != 6 {
		t.Fatal("cancelled work reached the issuer or unknown parent closed a task")
	}

	for _, reason := range []string{"run_timeout", "token_limit"} {
		for _, end := range []struct {
			status     session.Status
			userCancel bool
		}{
			{session.Cancelled, false}, {session.Cancelled, true},
			{session.Completed, false}, {session.Completed, true},
		} {
			name := reason + "_" + string(end.status)
			if end.userCancel {
				name += "_user_cancel"
			}
			t.Run(name, func(t *testing.T) {
				root := first
				root.InvocationID = uuid.New()
				job := *first.ReportJob
				job.JobID = uuid.New()
				root.ReportJob = &job
				parent, err := admit(root, "Hello")
				if err != nil {
					t.Fatal(err)
				}
				child := root
				child.InvocationID = uuid.New()
				next := job
				next.PreviousInvocationID = new(root.InvocationID)
				child.ReportJob = &next
				if err := s.Mutate(t.Context(), parent.SessionID, false, func(tx pgx.Tx, r *SessionRecord) error {
					run, err := GetRun(t.Context(), tx, r.ID, parent.RunID)
					if err != nil {
						return err
					}
					run.Status = session.Cancelling
					run.StopReason = new(reason)
					run.CancelRequestedAt = new(time.Now().UTC())
					return PublishRun(t.Context(), tx, r, &run)
				}); err != nil {
					t.Fatal(err)
				}
				_, err = admit(child, "Hello")
				requireCode(t, err, "report_job_unconfirmed")
				if end.userCancel {
					if _, err := s.Cancel(t.Context(), parent.SessionID, parent.RunID); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.Mutate(t.Context(), parent.SessionID, false, func(tx pgx.Tx, r *SessionRecord) error {
					run, err := GetRun(t.Context(), tx, r.ID, parent.RunID)
					if err != nil {
						return err
					}
					return AgentFinished(t.Context(), tx, r, &run, end.status, nil, nil)
				}); err != nil {
					t.Fatal(err)
				}
				_, err = admit(child, "Hello")
				if end.userCancel {
					requireCode(t, err, "report_job_unconfirmed")
				} else if err != nil {
					t.Fatal("machine limit blocked the signed successor", err)
				}
			})
		}
	}
}
