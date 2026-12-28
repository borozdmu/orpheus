package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// Only the signed ordinary continuation may produce a receipt. A replacement
// must explicitly name that receipt, never infer it from missing history.
func (a Admission) sessionRefusalCandidate() bool {
	if !a.RetainAssignment || a.AccessContext == nil || a.AccessContext.Assignment == nil ||
		a.ScheduleProof != nil || a.RunID != uuid.Nil || a.FileScripts != nil {
		return false
	}
	if a.Create == nil {
		return a.SessionID != uuid.Nil && a.policySession.fileScriptConnector() == "mattermost"
	}
	dst := SessionRecord{Namespace: a.Create.Namespace, ExternalKey: a.Create.ExternalKey}
	return a.SessionID == uuid.Nil && a.Create.SessionRefusal != nil && a.Create.AllowMultipleRuns && dst.fileScriptConnector() == "mattermost"
}

func sessionRefusalConflict() error {
	return session.Problem(409, "session_refusal_conflict", "Cannot reconcile the refused Mattermost input with the source session.")
}

// Do not persist the signed envelope, access lists, messages or attachments.
// The assignment digest covers the exact author, readers, text and files.
// Bind the remaining scope and profile privately, without exposing scope keys.
type storedSessionRefusal struct {
	session.SessionRefusal
	ScopeDigest string `json:"scope_digest"`
}

func (r storedSessionRefusal) valid() bool {
	return r.Predecessor != uuid.Nil && r.InvocationID != uuid.Nil &&
		!r.ObservedAt.IsZero() && r.ObservedAt.Before(r.ExpiresAt) &&
		deliveryKey.MatchString(r.AssignmentDigest) && deliveryKey.MatchString(r.ScopeDigest) &&
		validModelRefusal(session.ModelRefusal{RequestKey: r.RequestKey, Anchor: r.Anchor, Revision: r.Revision, InputHash: r.InputHash, Versions: r.Versions})
}

func decodeSessionRefusal(params, result json.RawMessage) (storedSessionRefusal, error) {
	var r storedSessionRefusal
	if json.Unmarshal(params, &r) != nil || r.Consumed || !r.valid() {
		return r, errors.New("invalid stored session refusal")
	}
	if result != nil {
		var outcome struct {
			Consumed bool `json:"consumed"`
		}
		if json.Unmarshal(result, &outcome) != nil || !outcome.Consumed {
			return r, errors.New("invalid session refusal outcome")
		}
		r.Consumed = true
	}
	return r, nil
}

func sessionRefusals(ctx context.Context, q db.DBTX, records []SessionRecord) (map[uuid.UUID][]session.SessionRefusal, error) {
	var ids []uuid.UUID
	out := make(map[uuid.UUID][]session.SessionRefusal)
	for _, record := range records {
		if record.fileScriptConnector() == "mattermost" {
			ids = append(ids, record.ID)
			out[record.ID] = []session.SessionRefusal{}
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := db.New(q).SessionRefusals(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		r, err := decodeSessionRefusal(row.Parameters, row.Result)
		if err != nil {
			return nil, err
		}
		out[row.SessionID] = append(out[row.SessionID], r.SessionRefusal)
	}
	return out, nil
}

func matchingSessionRefusals(ctx context.Context, q *db.Queries, match db.MatchingFileScriptAttemptsParams, invocation uuid.UUID) ([]db.MatchingSessionRefusalsRow, error) {
	return q.MatchingSessionRefusals(ctx, db.MatchingSessionRefusalsParams{
		Namespace: match.Namespace, ExternalKey: match.ExternalKey, TriggerIds: match.TriggerIds,
		RequestKey: match.RequestKey, InvocationID: invocation.String(),
	})
}

func (c *scriptInput) sessionReceipt(record SessionRecord, a Admission, state servicecredentials.State, predecessor uuid.UUID, now time.Time) (storedSessionRefusal, error) {
	var r storedSessionRefusal
	if !a.sessionRefusalCandidate() || !a.signedSessionInput || !state.ContinuousRun() || state.Expired(now) ||
		state.Entries["kord"].Config.Protocol != agentcontract.Version || c.id != uuid.Nil {
		return r, sessionRefusalConflict()
	}
	task, ok := storedFileScriptSource(record, state)
	if !ok || task.Delivery.Connector != "mattermost" || !task.RetainsPermissions() || task.ReportJob != nil ||
		task.Confirmation.Digest != task.Digest() || !task.Confirmation.ObservedAt.Equal(state.Context.ContextObservedAt) ||
		task.Confirmation.ObservedAt.After(now) || task.Author.Namespace != state.Context.Subject.Namespace || task.Author.ID != state.Context.Subject.ID {
		return r, sessionRefusalConflict()
	}
	input, err := a.modelReceipt(c.match)
	if err != nil || task.Delivery.Message != input.Anchor {
		return r, sessionRefusalConflict()
	}
	for _, id := range c.match.TriggerIds {
		if !slices.ContainsFunc(input.Versions, func(v session.RefusedVersion) bool { return v.ID == id }) {
			return r, sessionRefusalConflict()
		}
	}
	// Never extend a declined admission with renewed grants.
	expires := task.Confirmation.ObservedAt.Add(20 * time.Minute)
	for _, entry := range state.Entries {
		if entry.Grant.ExpiresAt.Before(expires) {
			expires = entry.Grant.ExpiresAt
		}
		if entry.Grant.RunExpiresAt.Before(expires) {
			expires = entry.Grant.RunExpiresAt
		}
	}
	profile := record.Configuration.Public.Agent.Profile
	if a.ModelProfile != nil {
		profile = *a.ModelProfile
	}
	// CreateRun maps an omitted author list to an empty slice while
	// CreateSession keeps it nil. Both grant zero additional authors.
	binding, err := json.Marshal(struct {
		Profile string
		Scopes  map[string]string
		Allowed []session.AccessSubject `json:"allowed,omitempty"`
		Context session.AccessScopeContext
	}{profile, state.Scopes(), state.Context.AllowedInputSubjects, state.Context.ScopeContext})
	if err != nil {
		return r, err
	}
	sum := sha256.Sum256(binding)
	r.ScopeDigest = hex.EncodeToString(sum[:])
	r.SessionRefusal = session.SessionRefusal{
		RequestKey: input.RequestKey, Predecessor: predecessor, InvocationID: task.InvocationID,
		AssignmentDigest: task.Confirmation.Digest, ObservedAt: task.Confirmation.ObservedAt,
		ExpiresAt: expires, Anchor: input.Anchor, Revision: input.Revision, InputHash: input.InputHash, Versions: input.Versions,
	}
	if !r.valid() || !now.Before(r.ExpiresAt) {
		return r, sessionRefusalConflict()
	}
	return r, nil
}

// The capacity and route locks exclude competing admissions. The provisional
// replacement has no run yet, so the latest session with a run must still be
// the declined source. Reject any already accepted trigger or predecessor drift.
func (c *scriptInput) refusalSource(ctx context.Context, q *db.Queries, sid uuid.UUID) (uuid.UUID, error) {
	accepted, err := q.FileScriptInputAccepted(ctx, db.FileScriptInputAcceptedParams{Namespace: c.match.Namespace, ExternalKey: c.match.ExternalKey, TriggerIds: c.match.TriggerIds})
	if err != nil {
		return uuid.Nil, err
	}
	if accepted {
		return uuid.Nil, sessionRefusalConflict()
	}
	sources, err := q.ListSessionsDesc(ctx, db.ListSessionsDescParams{Namespace: &c.match.Namespace, ExternalKey: &c.match.ExternalKey, Activity: "all", FirstPage: true, PageLimit: 1})
	if err != nil {
		return uuid.Nil, err
	}
	if len(sources) != 1 || sources[0].ID != sid || !sources[0].AllowMultipleRuns ||
		(sources[0].SandboxState != "unavailable" && sources[0].SandboxState != "deleted" && sources[0].SandboxState != "deleting") {
		return uuid.Nil, sessionRefusalConflict()
	}
	last, err := q.LastSessionRun(ctx, sid)
	if err != nil {
		return uuid.Nil, err
	}
	if last.Status != session.Completed || last.CancelRequestedAt != nil {
		return uuid.Nil, sessionRefusalConflict()
	}
	return last.ID, nil
}

// Called only at the definitive session_unavailable branch, after checking
// the signed request, fresh grants and invocation under the admission locks.
func (s *Store) recordSessionRefusal(ctx context.Context, tx pgx.Tx, record SessionRecord, a Admission, state servicecredentials.State, c *scriptInput) error {
	q := db.New(tx)
	predecessor, err := c.refusalSource(ctx, q, record.ID)
	if err != nil {
		return err
	}
	prior, err := s.credentials(ctx, tx, record.ID, predecessor)
	if err != nil {
		return err
	}
	if !sameFileScriptSource(record, prior, state) {
		return sessionRefusalConflict()
	}
	r, err := c.sessionReceipt(record, a, state, predecessor, time.Now())
	if err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	n, err := q.RecordSessionRefusal(ctx, db.RecordSessionRefusalParams{ID: uuid.New(), SessionID: record.ID, Parameters: raw})
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("session refusal was not recorded")
	}
	return nil
}

func (r storedSessionRefusal) permits(next storedSessionRefusal, ref session.SessionRefusalRef, now time.Time) bool {
	return !r.Consumed && r.RequestKey == ref.RequestKey && r.RequestKey != next.RequestKey &&
		r.Predecessor == next.Predecessor && now.Before(r.ExpiresAt) && r.ObservedAt.Equal(next.ObservedAt) &&
		r.InvocationID == next.InvocationID && r.AssignmentDigest == next.AssignmentDigest && r.ScopeDigest == next.ScopeDigest &&
		r.Anchor == next.Anchor && r.Revision == next.Revision && r.InputHash == next.InputHash && slices.Equal(r.Versions, next.Versions)
}

// All Mattermost admissions enter here after verify acquires the route lock,
// including requests without a reference and rebatches on a different key.
// Consumption and the accepted replacement commit or roll back together.
func (c *scriptInput) checkSessionRefusals(ctx context.Context, tx pgx.Tx, record SessionRecord, a Admission, state servicecredentials.State) error {
	q := db.New(tx)
	var invocation uuid.UUID
	if a.AccessContext != nil {
		invocation = a.AccessContext.InvocationID
	}
	rows, err := matchingSessionRefusals(ctx, q, c.match, invocation)
	if err != nil {
		return err
	}
	var ref *session.SessionRefusalRef
	if a.Create != nil {
		ref = a.Create.SessionRefusal
	}
	if len(rows) == 0 && ref == nil {
		return nil
	}
	if ref == nil || len(rows) != 1 || rows[0].SessionID != ref.SessionID || rows[0].Result != nil {
		return sessionRefusalConflict()
	}
	r, err := decodeSessionRefusal(rows[0].Parameters, rows[0].Result)
	if err != nil {
		return err
	}
	last, err := c.refusalSource(ctx, q, ref.SessionID)
	if err != nil {
		return err
	}
	now := time.Now()
	next, err := c.sessionReceipt(record, a, state, last, now)
	if err != nil || !r.permits(next, *ref, now) {
		return sessionRefusalConflict()
	}
	n, err := q.ConsumeSessionRefusal(ctx, db.ConsumeSessionRefusalParams{ID: rows[0].ID, SessionID: ref.SessionID})
	if err != nil {
		return err
	}
	if n != 1 {
		return sessionRefusalConflict()
	}
	return nil
}
