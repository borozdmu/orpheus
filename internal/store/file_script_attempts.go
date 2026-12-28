package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

type FileScriptClaim struct {
	RefusalInput   *session.ModelRefusal `json:"-"`
	Anchor         string                `json:"anchor"`
	TriggerPostIDs []string              `json:"trigger_post_ids"`
	RequestSHA256  string                `json:"request_sha256"`
}

type fileScriptReservation struct {
	FileScriptClaim
	Key         uuid.UUID `json:"request_key"`
	PreviousRun uuid.UUID `json:"previous_run"`
}

func (r fileScriptReservation) valid() bool {
	return r.Key != uuid.Nil && r.PreviousRun != uuid.Nil && r.Anchor != "" &&
		slices.Contains(r.TriggerPostIDs, r.Anchor) && !slices.Contains(r.TriggerPostIDs, "") &&
		deliveryKey.MatchString(r.RequestSHA256)
}

func attemptConflict() error {
	return session.Problem(409, "file_script_attempt_conflict", "Reconcile this Mattermost input against the original session and its history.")
}

// The same input can be batched differently or target a new workspace on
// recovery. Serialize claims against admission on the whole conversation.
func lockScriptRoute(ctx context.Context, tx pgx.Tx, match db.MatchingFileScriptAttemptsParams) error {
	return Advisory(ctx, tx, LockKey("mattermost_file_scripts:"+match.Namespace+"\x00"+match.ExternalKey))
}

// Only the transaction inserting the reservation may tell the connector to
// submit. A commit error or a lost response leaves no second permission.
func (s *Store) ClaimFileScriptAttempt(ctx context.Context, sid, key uuid.UUID, claim FileScriptClaim, digest [sha256.Size]byte, signature string) (bool, error) {
	submit, refused := false, false
	err := s.Mutate(ctx, sid, false, func(tx pgx.Tx, record *SessionRecord) error {
		denied := session.Problem(403, "file_script_attempt_denied", "The connector does not own this conversation.")
		if record.fileScriptConnector() != "mattermost" {
			return denied
		}
		q := db.New(tx)
		last, err := q.LastSessionRun(ctx, sid)
		if err != nil {
			return err
		}
		reservation := fileScriptReservation{FileScriptClaim: claim, Key: key, PreviousRun: last.ID}
		if !reservation.valid() {
			return session.Problem(422, "invalid_file_script_attempt", "Invalid Mattermost input or request digest.")
		}
		// Use the same sealed source as checkCredentials. A completed legacy
		// assignment identifies the route without granting any new authority.
		old, err := s.credentials(ctx, tx, sid, last.ID)
		if err != nil {
			return err
		}
		if old.Context.Assignment != nil {
			owner, ok := storedFileScriptSource(*record, old)
			cfg := s.Profiles.Services["kord"].ProviderFor(&old.Context)
			if !ok || owner.ReportJob != nil || cfg == nil ||
				!s.CredentialClient.VerifyAssignmentEnvelope(*cfg, owner, agentcontract.FileScriptAttemptPath(sid), key, digest, signature) {
				return denied
			}
		} else if signature != "" || claim.RefusalInput != nil {
			return denied
		}
		match := db.MatchingFileScriptAttemptsParams{Namespace: *record.Namespace, ExternalKey: *record.ExternalKey, RequestKey: key.String(), TriggerIds: claim.TriggerPostIDs}
		if err := lockScriptRoute(ctx, tx, match); err != nil {
			return err
		}
		refusedInputs, err := matchingSessionRefusals(ctx, q, match, uuid.Nil)
		if err != nil {
			return err
		}
		if len(refusedInputs) != 0 {
			return sessionRefusalConflict()
		}
		attempts, err := q.MatchingFileScriptAttempts(ctx, match)
		if err != nil || len(attempts) != 0 {
			return err
		}
		accepted, err := q.FileScriptInputAccepted(ctx, db.FileScriptInputAcceptedParams{Namespace: match.Namespace, ExternalKey: match.ExternalKey, TriggerIds: match.TriggerIds})
		if err != nil || accepted {
			return err
		}
		if r := claim.RefusalInput; r != nil {
			invalid := session.Problem(422, "invalid_file_script_attempt", "Invalid Mattermost skill input.")
			if r.RequestKey != key || r.Anchor != claim.Anchor || r.Reason != "" || !strings.Contains(r.Revision, ":skills:") || len(r.Versions) != len(claim.TriggerPostIDs) || !validModelRefusal(*r) {
				return invalid
			}
			for i, v := range r.Versions {
				if v.ID != claim.TriggerPostIDs[i] {
					return invalid
				}
			}
			rows, err := q.MatchingModelRefusals(ctx, db.MatchingModelRefusalsParams{Namespace: match.Namespace, ExternalKey: match.ExternalKey, TriggerIds: match.TriggerIds})
			if err != nil {
				return err
			}
			if err := (&scriptInput{match: match}).checkRefusedVersions(*r, rows); err != nil {
				return err
			}
		}
		if !last.Status.Terminal() {
			return session.Problem(409, "session_busy", "Session already has an unfinished run.")
		}
		if !record.AllowMultipleRuns || record.SandboxState == "deleted" || record.SandboxState == "deleting" || record.SandboxState == "unavailable" {
			if claim.RefusalInput == nil {
				return attemptConflict()
			}
			r := *claim.RefusalInput
			r.Reason = "file_script_attempt_conflict"
			if err := insertModelRefusal(ctx, q, sid, r); err != nil {
				return err
			}
			refused = true
			return nil
		}
		raw, err := json.Marshal(reservation)
		if err != nil {
			return err
		}
		_, err = q.CreateOperation(ctx, db.CreateOperationParams{ID: uuid.New(), SessionID: sid, Kind: "mattermost_file_scripts", Parameters: raw})
		submit = err == nil
		return err
	})
	if refused && err == nil {
		return false, attemptConflict()
	}
	return submit && err == nil, err
}

func fileScriptAttempts(ctx context.Context, q db.DBTX, records []SessionRecord) (map[uuid.UUID][]session.FileScriptAttempt, error) {
	var ids []uuid.UUID
	out := make(map[uuid.UUID][]session.FileScriptAttempt)
	for _, record := range records {
		if record.fileScriptConnector() == "mattermost" {
			ids = append(ids, record.ID)
			out[record.ID] = []session.FileScriptAttempt{}
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := db.New(q).FileScriptAttempts(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		var r fileScriptReservation
		if json.Unmarshal(row.Parameters, &r) != nil || !r.valid() {
			return nil, errors.New("invalid file script attempt")
		}
		out[row.SessionID] = append(out[row.SessionID], session.FileScriptAttempt{RequestKey: r.Key, Anchor: r.Anchor, TriggerPostIDs: r.TriggerPostIDs, Status: row.Status, Reason: row.Reason})
	}
	return out, nil
}

// Preserve the original Mattermost route and all posts even when recovery
// switches from CreateRun to CreateSession after sandbox deletion.
type scriptInput struct {
	match       db.MatchingFileScriptAttemptsParams
	id          uuid.UUID
	previousRun uuid.UUID
}

func (a Admission) scriptInput(ctx context.Context, q db.DBTX) (*scriptInput, error) {
	record := a.policySession
	if a.Create != nil {
		record = &SessionRecord{Namespace: a.Create.Namespace, ExternalKey: a.Create.ExternalKey}
	}
	if record.fileScriptConnector() != "mattermost" {
		return nil, nil
	}
	var input struct {
		Anchor, Source, Workflow, Channel, Root string
		TriggerPostIDs                          []string `json:"trigger_post_ids"`
	}
	message := a.Messages[len(a.Messages)-1]
	if len(message.Metadata) > 0 {
		if err := json.Unmarshal(message.Metadata, &input); err != nil && a.FileScripts != nil {
			return nil, attemptConflict()
		}
	}
	match := db.MatchingFileScriptAttemptsParams{Namespace: *record.Namespace, ExternalKey: *record.ExternalKey, RequestKey: a.Key.String(), TriggerIds: input.TriggerPostIDs}
	if a.FileScripts == nil {
		// Include the native message key when a fallback lost its metadata.
		for _, m := range a.Messages {
			if m.ExternalKey != nil && strings.HasPrefix(*m.ExternalKey, "mm:v1:") {
				if i := strings.LastIndexByte(*m.ExternalKey, ':'); i >= 0 {
					match.TriggerIds = append(match.TriggerIds, (*m.ExternalKey)[i+1:])
				}
			}
		}
		if input.Anchor != "" {
			match.TriggerIds = append(match.TriggerIds, input.Anchor)
		}
		if a.AccessContext != nil && a.AccessContext.Assignment != nil {
			task, err := agentcontract.Decode(*a.AccessContext.Assignment)
			if err != nil {
				return nil, err
			}
			match.TriggerIds = append(match.TriggerIds, task.Delivery.Message)
		}
	}
	rows, err := db.New(q).MatchingFileScriptAttempts(ctx, match)
	if err != nil {
		return nil, err
	}
	check := &scriptInput{match: match}
	if a.FileScripts == nil {
		return check, check.verifyPriorAttempts(ctx, q, a, rows)
	}
	var r fileScriptReservation
	if len(rows) != 1 || rows[0].SessionID != a.SessionID || rows[0].Status != "pending" ||
		json.Unmarshal(rows[0].Parameters, &r) != nil || !r.valid() ||
		r.Key != a.Key || r.RequestSHA256 != hex.EncodeToString(a.FileScriptDigest[:]) ||
		r.Anchor != input.Anchor || !slices.Equal(r.TriggerPostIDs, input.TriggerPostIDs) ||
		match.Namespace != "mattermost/"+input.Workflow ||
		match.ExternalKey != input.Source+":channel:"+input.Channel+":thread:"+input.Root ||
		message.ExternalKey == nil || *message.ExternalKey != "mm:v1:"+input.Source+":"+input.Root+":"+input.Anchor {
		return nil, attemptConflict()
	}
	if a.AccessContext != nil && a.AccessContext.Assignment != nil {
		task, err := agentcontract.Decode(*a.AccessContext.Assignment)
		if err != nil || task.Delivery.Message != input.Anchor || task.ReportJob != nil {
			return nil, attemptConflict()
		}
	}
	check.id, check.previousRun = rows[0].ID, r.PreviousRun
	// Consume permission before issuing any credentials. Concurrent or delayed
	// copies cannot enter admission again, even if the first request failed.
	return check, check.transition(ctx, q, a.SessionID, "pending", "sending", nil)
}

func (c *scriptInput) transition(ctx context.Context, q db.DBTX, sid uuid.UUID, from, to string, outcome json.RawMessage) error {
	n, err := db.New(q).TransitionFileScriptAttempt(ctx, db.TransitionFileScriptAttemptParams{ID: c.id, SessionID: sid, PreviousStatus: from, NextStatus: to, Outcome: outcome})
	if err != nil {
		return err
	}
	if n != 1 {
		return attemptConflict()
	}
	return nil
}

// A failed reservation alone is ambiguous. Only an exact, durable refusal
// permits an edited post to enter a replacement session. Admission also
// reconciles every version under the route lock before creating work.
func (c *scriptInput) verifyPriorAttempts(ctx context.Context, q db.DBTX, a Admission, rows []db.Operation) error {
	if len(rows) == 0 {
		return nil
	}
	if a.Create == nil || !a.RetainAssignment || a.AccessContext == nil || a.AccessContext.Assignment == nil {
		return attemptConflict()
	}
	current, err := a.modelReceipt(c.match)
	if err != nil {
		return err
	}
	// Use the same version identity as every other refusal. A timestamp
	// alone cannot establish that the previously rejected post is unchanged.
	ids := make([]uuid.UUID, len(rows))
	for i, row := range rows {
		if row.Status != "failed" {
			return attemptConflict()
		}
		ids[i] = row.SessionID
	}
	receipts, err := db.New(q).ModelRefusals(ctx, ids)
	if err != nil {
		return err
	}
	for _, row := range rows {
		var prior fileScriptReservation
		if json.Unmarshal(row.Parameters, &prior) != nil || !prior.valid() || prior.Key == a.Key {
			return attemptConflict()
		}
		confirmed := false
		for _, receipt := range receipts {
			if receipt.SessionID != row.SessionID {
				continue
			}
			r, err := decodeModelRefusal(receipt.Parameters)
			if err != nil {
				return err
			}
			if r.RequestKey != prior.Key || r.Reason != "session_unavailable" || r.Anchor != prior.Anchor {
				continue
			}
			if !slices.EqualFunc(prior.TriggerPostIDs, r.Versions, func(id string, v session.RefusedVersion) bool { return id == v.ID }) {
				return attemptConflict()
			}
			if err := c.checkRefusedVersions(current, []json.RawMessage{receipt.Parameters}); err != nil {
				return err
			}
			confirmed = true
			break
		}
		if !confirmed {
			return attemptConflict()
		}
	}
	return nil
}

// Called with the session locked, before inserting the new run.
func (c *scriptInput) verify(ctx context.Context, tx pgx.Tx, sid uuid.UUID, a Admission) error {
	if err := lockScriptRoute(ctx, tx, c.match); err != nil {
		return err
	}
	if c.id == uuid.Nil {
		rows, err := db.New(tx).MatchingFileScriptAttempts(ctx, c.match)
		if err != nil {
			return err
		}
		return c.verifyPriorAttempts(ctx, tx, a, rows)
	}
	last, err := db.New(tx).LastSessionRun(ctx, sid)
	if err != nil {
		return err
	}
	if last.ID != c.previousRun {
		return attemptConflict()
	}
	return nil
}
