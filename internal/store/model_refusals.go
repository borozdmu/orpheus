package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

func (a Admission) modelRefusalCandidate() bool {
	return a.Create == nil && a.RunID == uuid.Nil && a.ModelProfile != nil &&
		a.RetainAssignment && a.policySession.fileScriptConnector() == "mattermost"
}

func (a Admission) skillRefusalCandidate() bool {
	return a.Create == nil && a.RunID == uuid.Nil && a.FileScripts != nil && a.RetainAssignment &&
		a.AccessContext != nil && a.AccessContext.Assignment != nil && a.policySession.fileScriptConnector() == "mattermost" &&
		strings.Contains(a.FileScripts.BeforeRun, "\n# orpheus-skills-sha256=")
}

func incompatibleModel(err error) bool {
	problem, ok := errors.AsType[*session.APIError](err)
	return ok && problem.Status == 422 && problem.Problem.Code == "incompatible_model_profile"
}

// Match the receiver's joinedInput before masking, without retaining its text.
func modelInputHash(messages []session.TextMessage) string {
	h := sha256.New()
	for _, m := range messages {
		h.Write([]byte(m.Text))
	}
	return hex.EncodeToString(h.Sum(nil))
}

var (
	mattermostPostID = regexp.MustCompile(`^[a-z0-9]{26}$`)
	// Workflow token, semantic configuration digest and optional skill bundle digest.
	mattermostRevision = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}:[0-9a-f]{64}(?::skills:[0-9a-f]{64})?$`)
)

// Parse only the routing and version fields. Context posts, files, authors and
// the rest of the signed envelope must never be copied into an operation.
func (a Admission) modelReceipt(match db.MatchingFileScriptAttemptsParams) (session.ModelRefusal, error) {
	var meta struct {
		Anchor, Source, Workflow, Channel, Root, Revision string
		TriggerIDs                                        []string `json:"trigger_post_ids"`
		Versions                                          []struct {
			ID     string `json:"id"`
			EditAt *int64 `json:"edit_at"`
			SHA256 string `json:"sha256"`
		} `json:"versions"`
	}
	invalid := session.Problem(409, "model_refusal_conflict", "Cannot confirm the Mattermost input versions.")
	m := a.Messages[len(a.Messages)-1]
	if json.Unmarshal(m.Metadata, &meta) != nil || a.Key == uuid.Nil ||
		len(meta.TriggerIDs) == 0 || meta.TriggerIDs[0] != meta.Anchor ||
		!mattermostRevision.MatchString(meta.Revision) ||
		match.Namespace != "mattermost/"+meta.Workflow ||
		match.ExternalKey != meta.Source+":channel:"+meta.Channel+":thread:"+meta.Root ||
		m.ExternalKey == nil || *m.ExternalKey != "mm:v1:"+meta.Source+":"+meta.Root+":"+meta.Anchor {
		return session.ModelRefusal{}, invalid
	}
	byID := make(map[string]session.RefusedVersion, len(meta.TriggerIDs))
	for _, id := range meta.TriggerIDs {
		if !mattermostPostID.MatchString(id) {
			return session.ModelRefusal{}, invalid
		}
		byID[id] = session.RefusedVersion{}
	}
	for _, v := range meta.Versions {
		if prior, trigger := byID[v.ID]; !trigger {
			continue
		} else if prior.ID != "" || v.EditAt == nil || *v.EditAt < 0 || !deliveryKey.MatchString(v.SHA256) {
			return session.ModelRefusal{}, invalid
		}
		byID[v.ID] = session.RefusedVersion{ID: v.ID, EditAt: *v.EditAt, SHA256: v.SHA256}
	}
	r := session.ModelRefusal{RequestKey: a.Key, Anchor: meta.Anchor, Revision: meta.Revision, InputHash: a.modelInputHash}
	for _, id := range meta.TriggerIDs {
		v := byID[id]
		if v.ID == "" {
			return session.ModelRefusal{}, invalid
		}
		r.Versions = append(r.Versions, v)
		delete(byID, id)
	}
	return r, nil
}

func decodeModelRefusal(raw json.RawMessage) (session.ModelRefusal, error) {
	var r session.ModelRefusal
	if json.Unmarshal(raw, &r) != nil || !validModelRefusal(r) {
		return session.ModelRefusal{}, errors.New("invalid stored model refusal")
	}
	return r, nil
}

func validModelRefusal(r session.ModelRefusal) bool {
	if r.Reason != "" && ((r.Reason != "session_unavailable" && r.Reason != "file_script_attempt_conflict") || !strings.Contains(r.Revision, ":skills:")) {
		return false
	}
	if r.RequestKey == uuid.Nil || !mattermostRevision.MatchString(r.Revision) ||
		!deliveryKey.MatchString(r.InputHash) || len(r.Versions) == 0 || r.Versions[0].ID != r.Anchor {
		return false
	}
	seen := make(map[string]bool, len(r.Versions))
	for _, v := range r.Versions {
		if seen[v.ID] {
			return false
		}
		seen[v.ID] = true
		if !mattermostPostID.MatchString(v.ID) || v.EditAt < 0 || !deliveryKey.MatchString(v.SHA256) {
			return false
		}
	}
	return true
}

// verify already holds the conversation lock, including on replacement sessions.
// A new workflow revision, request key or batch does not make a refused post new.
func (c *scriptInput) checkModelRefusals(ctx context.Context, tx pgx.Tx, a Admission) error {
	if c == nil || len(c.match.TriggerIds) == 0 {
		return nil
	}
	rows, err := db.New(tx).MatchingModelRefusals(ctx, db.MatchingModelRefusalsParams{
		Namespace: c.match.Namespace, ExternalKey: c.match.ExternalKey, TriggerIds: c.match.TriggerIds,
	})
	if err != nil || len(rows) == 0 {
		return err
	}
	return c.reconcileModelRefusals(a, rows)
}

func (c *scriptInput) reconcileModelRefusals(a Admission, rows []json.RawMessage) error {
	current, err := a.modelReceipt(c.match)
	if err != nil {
		return err
	}
	return c.checkRefusedVersions(current, rows)
}

func (c *scriptInput) checkRefusedVersions(current session.ModelRefusal, rows []json.RawMessage) error {
	versions := make(map[string]session.RefusedVersion, len(current.Versions))
	for _, v := range current.Versions {
		versions[v.ID] = v
	}
	for _, raw := range rows {
		prior, err := decodeModelRefusal(raw)
		if err != nil {
			return err
		}
		for _, v := range prior.Versions {
			// A fallback key or signed anchor cannot silently disappear
			// from the supplied trigger list to evade reconciliation.
			next, present := versions[v.ID]
			if next == v || !present && slices.Contains(c.match.TriggerIds, v.ID) {
				return session.Problem(409, "model_refusal_conflict", "Reconcile this Mattermost input against the original session history.")
			}
		}
	}
	return nil
}

// The tentative run and hook changes have been rolled back to the savepoint.
// The outer transaction still owns the session, invocation and route locks.
func (s *Store) recordModelRefusal(ctx context.Context, tx pgx.Tx, record SessionRecord, a Admission, state servicecredentials.State, input *scriptInput, reason string) error {
	q := db.New(tx)
	last, err := q.LastSessionRun(ctx, record.ID)
	if err != nil {
		return err
	}
	old, err := s.credentials(ctx, tx, record.ID, last.ID)
	if err != nil {
		return err
	}
	task, ok := storedFileScriptSource(record, state)
	denied := session.Problem(403, "assignment_request_unconfirmed", "Cannot confirm the Mattermost input route.")
	if !ok || input == nil || task.ReportJob != nil || task.Delivery.Connector != "mattermost" ||
		state.Entries["kord"].Config.Protocol != agentcontract.Version || !sameFileScriptSource(record, old, state) {
		return denied
	}
	r, err := a.modelReceipt(input.match)
	if err != nil {
		return err
	}
	if task.Delivery.Message != r.Anchor {
		return denied
	}
	if reason == "session_unavailable" {
		_, digest, ok := strings.Cut(r.Revision, ":skills:")
		if !ok || !skillMarker(a.FileScripts.BeforeRun, digest) || !skillMarker(a.FileScripts.AfterRun, digest) {
			return denied
		}
	}
	r.Reason = reason
	if err := insertModelRefusal(ctx, q, record.ID, r); err != nil {
		return err
	}
	if input.id != uuid.Nil {
		return input.transition(ctx, tx, record.ID, "sending", "failed", nil)
	}
	return nil
}

func skillMarker(script, digest string) bool {
	first, rest, ok := strings.Cut(script, "\n")
	marker, _, line := strings.Cut(rest, "\n")
	return ok && line && strings.HasPrefix(first, "#!") && marker == "# orpheus-skills-sha256="+digest
}

func insertModelRefusal(ctx context.Context, q *db.Queries, sid uuid.UUID, r session.ModelRefusal) error {
	if !validModelRefusal(r) {
		return attemptConflict()
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	n, err := q.RecordModelRefusal(ctx, db.RecordModelRefusalParams{ID: uuid.New(), SessionID: sid, Parameters: raw})
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("model refusal was not recorded")
	}
	return nil
}

func modelRefusals(ctx context.Context, q db.DBTX, records []SessionRecord) (map[uuid.UUID][]session.ModelRefusal, error) {
	var ids []uuid.UUID
	out := make(map[uuid.UUID][]session.ModelRefusal)
	for _, record := range records {
		if record.fileScriptConnector() == "mattermost" {
			ids = append(ids, record.ID)
			out[record.ID] = []session.ModelRefusal{}
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := db.New(q).ModelRefusals(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		r, err := decodeModelRefusal(row.Parameters)
		if err != nil {
			return nil, err
		}
		out[row.SessionID] = append(out[row.SessionID], r)
	}
	return out, nil
}
