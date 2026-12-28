package store

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
)

// Synthetic inputs for the extra condition. No real admission or operator assertion.
func groupRunFacts(t *testing.T, record SessionRecord, run RunRecord, agent, connector, kind string) (servicecredentials.State, agentcontract.Assignment) {
	t.Helper()
	author := agentcontract.Principal{Namespace: connector + ":team", ID: "17", PrincipalID: "17"}
	chat := "-17"
	if connector == "mattermost" {
		author.ID, chat = strings.Repeat("a", 26), strings.Repeat("c", 26)
	}
	audience := agentcontract.Audience{Kind: "exact", Instance: "chat", ChannelID: chat, ChannelType: kind, Complete: true}
	if kind == "O" {
		audience.Kind = "team-current"
		audience.Groups = []agentcontract.AudienceGroup{{Instance: "chat", TeamID: "team", Revision: "1"}}
	}
	occurrence, schedule := uuid.New(), uuid.NewString()
	a := agentcontract.Assignment{Schema: agentcontract.Version, Agent: agent, ContinuousRun: true, InvocationID: occurrence,
		Author: author, Readers: []agentcontract.Principal{author}, Audience: audience, Text: "brief", Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC()},
		Delivery:      agentcontract.Route{Connector: connector, Source: "bot", Chat: chat, Thread: "space-schedule:" + schedule, Message: "space-occurrence:" + occurrence.String()},
		ScheduledText: &agentcontract.ScheduledText{Schema: agentcontract.ScheduledFullTextSchema, WorkspaceID: uuid.NewString(), ScheduleID: schedule, OccurrenceID: occurrence.String(), BriefSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("brief")))}}
	if err := a.Seal(strings.Repeat("s", 40)); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	cfg := servicecredentials.Config{Protocol: agentcontract.Version, ProjectServices: []string{"google-connection-0"}, ScheduleCompletionIssuer: "fixture",
		Endpoint: "https://fixture.invalid/issue", SecretEnv: "FIXTURE_PROVIDER", TokenFile: "~/.kord/run.token", AudienceEndpoint: "https://fixture.invalid/check", AudienceSecretEnv: "FIXTURE_AUDIENCE"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	b := servicecredentials.ScheduleBinding{Schema: "schedule-agent-binding.v2", KeyID: "fixture", WorkspaceID: a.ScheduledText.WorkspaceID,
		InstanceID: uuid.NewString(), GenerationID: uuid.NewString(), PolicyAgent: agent, DeploymentID: uuid.NewString(), OperatorBindingID: uuid.NewString(), InvocationID: occurrence.String(), AssignmentDigest: a.Confirmation.Digest}
	p := &servicecredentials.ScheduleAdmissionProof{Version: 2, Binding: b, Connector: connector, Source: "bot", Agent: agent, Path: "/api/v1/sessions",
		Key: uuid.New(), RequestSHA256: strings.Repeat("a", 64), Signature: strings.Repeat("b", 64), SessionID: record.ID, RunID: run.ID, FullText: true}
	p.ConfigSHA256, err = servicecredentials.ScheduleConfigDigest(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.SessionConfigSHA256, err = scheduleSessionConfigDigest(record)
	if err != nil {
		t.Fatal(err)
	}
	state := servicecredentials.State{RetainedAssignment: true, ScheduleProof: p, Context: session.AccessContext{InvocationID: occurrence, Assignment: new(json.RawMessage(raw))},
		Entries: map[string]servicecredentials.Entry{"kord": {Config: cfg, Grant: servicecredentials.Grant{ContinuousRun: true, CredentialID: uuid.NewString(), ScopeKey: "fixture"}}}}
	if _, ok := scheduleCleanupMetadata(state, record.ID, run.ID); !ok {
		t.Fatal("invalid fixture")
	}
	return state, a
}

func TestFreshKordGroupRun(t *testing.T) {
	for _, tc := range []struct {
		agent, connector, kind string
		want                   bool
	}{
		{"devkord", "telegram", "telegram-managed", true},
		{"devkord", "mattermost", "P", true},
		{"finance", "mattermost", "P", true},
		{"finance", "mattermost", "G", true},
		{"devkord", "mattermost", "O", true},
		{"mark", "telegram", "telegram-managed", false},
		{"cxassist", "mattermost", "P", false},
		{"devkord", "telegram", "telegram-private", false},
		{"finance", "mattermost", "D", false},
	} {
		t.Run(tc.agent+"/"+tc.connector+"/"+tc.kind, func(t *testing.T) {
			rec := SessionRecord{ID: uuid.New(), NextRunNumber: 2}
			rec.Configuration.Public.Sandbox.Services = []session.Service{{Code: "kord"}}
			run := RunRecord{ID: uuid.New(), SessionID: rec.ID, Number: 1, Services: []session.Service{}}
			state, a := groupRunFacts(t, rec, run, tc.agent, tc.connector, tc.kind)
			if freshKordGroupRun(rec, run, state, a) != tc.want {
				t.Fatal("wrong route decision")
			}
			if !tc.want {
				return
			}
			for _, name := range []string{"proof", "version", "full", "path", "session", "run", "session-owner", "multi", "number", "next", "origin", "sandbox", "another", "mixed", "duplicate", "unknown-run-services", "extra", "additional-kord", "grant", "more-grants", "retention", "assignment", "workspace", "occurrence", "config", "projection-missing", "projection-nonempty"} {
				t.Run(name, func(t *testing.T) {
					r, v := rec, run
					s, b := groupRunFacts(t, r, v, tc.agent, tc.connector, tc.kind)
					p := s.ScheduleProof
					switch name {
					case "proof":
						s.ScheduleProof = nil
					case "version":
						p.Version = 1
					case "full":
						p.FullText = false
					case "path":
						p.Path += "/" + r.ID.String() + "/runs"
					case "session":
						p.SessionID = uuid.New()
					case "run":
						p.RunID = uuid.New()
					case "session-owner":
						v.SessionID = uuid.New()
					case "multi":
						r.AllowMultipleRuns = true
					case "number":
						v.Number = 2
					case "next":
						r.NextRunNumber = 3
					case "origin":
						s.OriginScripts = new(servicecredentials.ScheduleOriginScripts)
					case "sandbox":
						r.Configuration.Public.Sandbox.Services = nil
					case "another":
						r.Configuration.Public.Sandbox.Services = []session.Service{{Code: "other"}}
					case "mixed":
						r.Configuration.Public.Sandbox.Services = []session.Service{{Code: "kord"}, {Code: "other"}}
					case "duplicate":
						r.Configuration.Public.Sandbox.Services = []session.Service{{Code: "kord"}, {Code: "kord"}}
					case "unknown-run-services":
						v.Services = nil
					case "extra":
						v.Services = []session.Service{{Code: "unprotected"}}
					case "additional-kord":
						v.Services = []session.Service{{Code: "kord"}}
					case "grant":
						delete(s.Entries, "kord")
					case "more-grants":
						s.Entries["other"] = s.Entries["kord"]
					case "retention":
						s.RetainedAssignment = false
					case "assignment":
						s.Context.Assignment = nil
					case "workspace":
						p.Binding.WorkspaceID = uuid.NewString()
					case "occurrence":
						s.Context.InvocationID = uuid.New()
					case "config":
						p.ConfigSHA256 = strings.Repeat("f", 64)
					case "projection-missing", "projection-nonempty":
						entry := s.Entries["kord"]
						entry.Config.ProjectServices = nil
						if name == "projection-nonempty" {
							entry.Config.ProjectServices = []string{"kord"}
						}
						s.Entries["kord"] = entry
						var err error
						p.ConfigSHA256, err = servicecredentials.ScheduleConfigDigest(entry.Config)
						if err != nil {
							t.Fatal(err)
						}
					}
					if freshKordGroupRun(r, v, s, b) {
						t.Fatal("accepted inconsistent facts")
					}
				})
			}
		})
	}
}

func TestScheduledTelegramJob(t *testing.T) {
	state, a := groupRunFacts(t, SessionRecord{ID: uuid.New()}, RunRecord{Run: session.Run{ID: uuid.New()}}, "devkord", "telegram", "telegram-managed")
	key, job := state.ScheduleProof.Key, uuid.NewString()
	for _, tc := range []string{"same", "old-index", "different-job", "unprotected", "foreign-operation", "foreign-occurrence", "foreign-owner", "different-digest", "inputs", "missing", "extra-env-field"} {
		t.Run(tc, func(t *testing.T) {
			request := map[string]any{"schema": 1, "job_id": job, "url": "https://files.invalid/telegram-files/v1/" + job, "protected": true, "previous_index": "", "token": strings.Repeat("x", 40)}
			receipt := map[string]any{"schedule_id": a.ScheduledText.ScheduleID, "occurrence_id": a.ScheduledText.OccurrenceID, "assignment_digest": a.Confirmation.Digest, "author": a.Author.Namespace + ":" + a.Author.ID}
			meta := map[string]any{"schema": "telegram.input.v1", "purpose": "scheduled_file_job", "source": a.Delivery.Source, "chat_id": a.Delivery.Chat, "operation_key": key.String(), "file_job": job, "inputs": []string{}, "scheduled_file_receipt": receipt}
			switch tc {
			case "old-index":
				request["previous_index"] = "old"
			case "different-job":
				meta["file_job"] = uuid.NewString()
			case "unprotected":
				request["protected"] = false
			case "foreign-operation":
				meta["operation_key"] = uuid.NewString()
			case "foreign-occurrence":
				receipt["occurrence_id"] = uuid.NewString()
			case "foreign-owner":
				receipt["author"] = "other"
			case "different-digest":
				receipt["assignment_digest"] = strings.Repeat("e", 64)
			case "inputs":
				meta["inputs"] = []string{"file"}
			case "missing":
				delete(meta, "inputs")
			case "extra-env-field":
				request["other"] = true
			}
			raw, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(meta)
			if err != nil {
				t.Fatal(err)
			}
			if scheduledTelegramJob(string(raw), data, key, a) != (tc == "same") {
				t.Fatal("incorrect file job correlation")
			}
		})
	}
}
