package servicecredentials

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestCurrentGroupOnlyOnFreshAdmission(t *testing.T) {
	key := strings.Repeat("x", 40)
	t.Setenv("GROUP_TEST_KEY", key)
	actor := agentcontract.Principal{Namespace: "mm", ID: "owner", PrincipalID: "42"}
	group := agentcontract.Assignment{
		Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: "finance", DeliveryJournal: true,
		Author: actor, Readers: []agentcontract.Principal{actor, {Namespace: "mm", ID: "peer", PrincipalID: "43"}}, Text: "request",
		Delivery:     agentcontract.Route{Connector: "mattermost", Source: "test", Chat: "room", Thread: "thread", Message: "post"},
		Audience:     agentcontract.Audience{Kind: "exact", Instance: "test", ChannelID: "room", ChannelType: "G", Complete: true},
		Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC()},
	}
	var calls atomic.Int32
	mux := http.NewServeMux()
	// A matching witness alone cannot replace local signature and age checks.
	mux.HandleFunc("/witness", func(w http.ResponseWriter, r *http.Request) {
		var a agentcontract.Assignment
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
			t.Error(err)
			return
		}
		_ = json.NewEncoder(w).Encode(agentcontract.Witness{InvocationID: a.InvocationID.String(), Digest: a.Digest(), ObservedAt: time.Now().UTC()})
	})
	mux.HandleFunc("/issue", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		if _, ok := body["current_group"]; ok {
			t.Error("unexpected current_group")
		}
		grant := testGrant()
		grant.ContinuousRun = body["continuous_run"] == true
		if grant.ContinuousRun {
			grant.RunExpiresAt = grant.ExpiresAt.Add(900 * time.Second)
		}
		_ = json.NewEncoder(w).Encode(grant)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	cfg := Config{Endpoint: srv.URL + "/issue", Protocol: agentcontract.Version, SecretEnv: "GROUP_TEST_KEY", TokenFile: "~/.kord/run.token", AudienceEndpoint: srv.URL + "/witness", AudienceSecretEnv: "GROUP_TEST_KEY"}
	client := Client{HTTP: srv.Client()}
	for _, name := range []string{"wrong signature", "expired", "retained", "schedule proof", "continuous", "other service"} {
		t.Run(name, func(t *testing.T) {
			a := group
			if name == "expired" {
				a.Confirmation.ObservedAt = a.Confirmation.ObservedAt.Add(-21 * time.Minute)
			}
			if name == "continuous" {
				a.DeliveryJournal = false
				a.ContinuousRun = true
			}
			if err := a.Seal(key); err != nil {
				t.Fatal(err)
			}
			if name == "wrong signature" {
				a.Confirmation.Receipt = ""
			}
			raw, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			access := session.AccessContext{InvocationID: a.InvocationID, Subject: session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}, Assignment: new(json.RawMessage(raw)), ContextObservedAt: a.Confirmation.ObservedAt}
			before := calls.Load()
			switch name {
			case "schedule proof":
				_, err = client.IssueForScheduleRequest(t.Context(), cfg, "kord", access, false, &ScheduleAdmissionProof{}, "profile")
			case "other service":
				_, err = client.Issue(t.Context(), cfg, "other", access)
			default:
				_, err = client.IssueForRequest(t.Context(), cfg, "kord", access, name == "retained" || a.ContinuousRun)
			}
			if name == "other service" || a.ContinuousRun {
				if err != nil || calls.Load() != before+1 {
					t.Fatal("ordinary projection changed", err)
				}
			} else if err == nil || calls.Load() != before {
				t.Fatal("invalid group admission reached provider", err)
			}
		})
	}
}
