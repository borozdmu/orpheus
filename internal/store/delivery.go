package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

const deliveryPrefix = "mattermost_delivery:"

var (
	deliveryKey = regexp.MustCompile("^[0-9a-f]{64}$")
	replyKey    = regexp.MustCompile("^[a-z0-9]{26}$")
)

type DeliveryUpdate struct {
	TextSHA256     *string
	witness        *agentcontract.ReplyDeliveryWitness
	PartID, Action string
	Part, Parts    int
	ReplyID        *string
	AttemptID      uuid.UUID
	Digest         [sha256.Size]byte
	Signature      string
}

// Fetch once per public run page. Session summaries, worker projections
// and events do not need or duplicate native delivery records.
func publicRuns(ctx context.Context, q db.DBTX, records []RunRecord) ([]session.Run, error) {
	out, err := RunViews(ctx, q, records)
	if err != nil || len(out) == 0 {
		return out, err
	}
	ids := make([]uuid.UUID, len(out))
	byRun := make(map[uuid.UUID]*session.Run, len(out))
	for i := range out {
		ids[i] = out[i].ID
		byRun[ids[i]] = &out[i]
	}
	rows, err := db.New(q).DeliveryAttempts(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		var d session.DeliveryAttempt
		if row.RunID == nil || byRun[*row.RunID] == nil || json.Unmarshal(row.Result, &d) != nil || row.ID != d.AttemptID || row.Kind != deliveryPrefix+d.PartID || row.Status != d.Status {
			return nil, errors.New("invalid delivery record")
		}
		run := byRun[*row.RunID]
		run.Deliveries = append(run.Deliveries, d)
	}
	return out, nil
}

// Only for the assignment loaded from this run. A receipt proves ownership
// of the route, never a current audience or authority to read data.
func (s *Store) deliveryBinding(cfg servicecredentials.Config, access session.AccessContext, a agentcontract.Assignment) bool {
	if !a.UsesDeliveryJournal() || a.Delivery.Connector != "mattermost" || a.ReportJob != nil {
		return false
	}
	if a.ContinuousRun {
		return s.CredentialClient.ConfirmStoredAssignment(cfg, access, a.Confirmation.Digest) == nil
	}
	return a.Author.Namespace == access.Subject.Namespace && a.Author.ID == access.Subject.ID &&
		!a.Confirmation.ObservedAt.After(time.Now()) && s.CredentialClient.VerifyHistoricalAssignment(cfg, a) == nil
}

// The signed route survives expiry of the run's credentials. Never open or
// refresh a credential to reconcile a receipt, or ask for current membership.
func (s *Store) verifyDelivery(ctx context.Context, tx pgx.Tx, record *SessionRecord, run RunRecord, u DeliveryUpdate) error {
	rid := run.ID
	denied := session.Problem(403, "delivery_unconfirmed", "The connector does not own this run.")
	row, err := db.New(tx).GetServiceCredentials(ctx, rid)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var access session.AccessContext
	if err != nil || json.Unmarshal(row.AccessContext, &access) != nil || access.Assignment == nil || record.Namespace == nil || !strings.HasPrefix(*record.Namespace, "mattermost/") || record.ExternalKey == nil {
		return denied
	}
	a, err := agentcontract.Decode(*access.Assignment)
	cfg := s.Profiles.Services["kord"].ProviderFor(&access)
	if err != nil || cfg == nil ||
		a.InvocationID != row.InvocationID || a.InvocationID != access.InvocationID ||
		*record.ExternalKey != sourceKey(a) ||
		!s.deliveryBinding(*cfg, access, a) ||
		!s.CredentialClient.VerifyAssignmentEnvelope(*cfg, a, agentcontract.DeliveryPath(record.ID, rid), u.AttemptID, u.Digest, u.Signature) {
		return denied
	}
	// Only signed continuous Counsel and Finance routes can settle an audience check.
	// Reviewed single replies and other agents retain their existing contract.
	protected := (a.Agent == "counsel" || a.Agent == "finance") && a.ContinuousRun && a.MattermostReply == nil
	if (u.Action == "audience_revoked" || u.Action == "send_not_started") && !protected {
		return denied
	}
	if protected && u.Action == "claim" {
		// Hold all remaining fragments of the same answer, even for an old
		// receiver snapshot. Mutate already holds the session lock.
		rows, err := db.New(tx).DeliveryAttempts(ctx, []uuid.UUID{rid})
		if err != nil {
			return err
		}
		for _, row := range rows {
			if row.Status != "failed" || row.Kind == deliveryPrefix+u.PartID {
				continue
			}
			var prior session.DeliveryAttempt
			if json.Unmarshal(row.Result, &prior) != nil || prior.Reason == "audience_revoked" {
				return denied
			}
		}
	}
	if a.MattermostReply != nil {
		if access.Validate() != nil || row.RunID != run.ID || record.ID != run.SessionID {
			return denied
		}
		if err := s.checkReplyDelivery(ctx, tx, record, run, a, u); err != nil {
			return err
		}
		if u.Action == "claim" && (u.witness == nil || u.TextSHA256 == nil || u.witness.Binding != replyBinding(run, u) ||
			u.witness.Digest != a.Confirmation.Digest || u.witness.InvocationID != a.InvocationID.String() ||
			time.Since(u.witness.ObservedAt) < -5*time.Second || time.Since(u.witness.ObservedAt) >= 30*time.Second) {
			return denied
		}
		return nil
	}
	if u.TextSHA256 != nil {
		return denied
	}
	return nil
}

// Mutate locks exactly one session. Only the transaction inserting a new
// attempt can grant Send. A lost claim response never reopens the attempt.
func (s *Store) RecordDelivery(ctx context.Context, sid, rid uuid.UUID, u DeliveryUpdate) (session.DeliveryDecision, error) {
	var out session.DeliveryDecision
	bad := session.Problem(422, "invalid_delivery", "Invalid delivery transition.")
	if u.AttemptID == uuid.Nil || !deliveryKey.MatchString(u.PartID) || u.Part < 0 || u.Part >= u.Parts ||
		(u.Action == "receipt_verified") != (u.ReplyID != nil) || u.ReplyID != nil && !replyKey.MatchString(*u.ReplyID) {
		return out, bad
	}
	preflight := false
	switch u.Action {
	case "claim", "receipt_verified", "send_rejected", "send_unconfirmed", "send_rate_limited", "audience_revoked", "send_not_started":
	case "output_binding_invalid", "receipt_conflict", "pre_send_check", "attachment_missing":
		preflight = true
	default:
		return out, bad
	}
	if err := s.confirmReplyClaim(ctx, s.Pool, sid, rid, &u); err != nil {
		return out, err
	}
	err := s.Mutate(ctx, sid, false, s.deliveryTransition(ctx, sid, rid, u, preflight, &out, bad))
	if err != nil {
		return session.DeliveryDecision{}, err
	}
	return out, nil
}

func (s *Store) deliveryTransition(ctx context.Context, sid, rid uuid.UUID, u DeliveryUpdate, preflight bool, out *session.DeliveryDecision, bad error) func(pgx.Tx, *SessionRecord) error {
	return func(tx pgx.Tx, record *SessionRecord) error {
		run, err := GetRun(ctx, tx, sid, rid)
		if err != nil {
			return err
		}
		if err := s.verifyDelivery(ctx, tx, record, run, u); err != nil {
			return err
		}
		q := db.New(tx)
		kind := deliveryPrefix + u.PartID
		o, err := q.FindOperation(ctx, db.FindOperationParams{SessionID: sid, RunID: &rid, Kind: kind})
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		found := err == nil
		d := &out.Attempt
		if found {
			if json.Unmarshal(o.Result, d) != nil || d.AttemptID != o.ID || d.Status != o.Status || d.PartID != u.PartID || d.Part != u.Part || d.Parts != u.Parts {
				return bad
			}
			// A definitive denial supersedes a failed preflight without a
			// synthetic claim. Only the current sender may settle "sending".
			switch {
			case u.Action == "audience_revoked" && d.Status == "failed":
				if d.Reason == "audience_revoked" || d.Reason == "send_rejected" {
					return nil
				}
			case preflight || u.Action == "claim":
				if d.Status != "failed" || d.Reason == "send_rejected" || d.Reason == "audience_revoked" || u.AttemptID == o.ID || preflight {
					return nil
				}
			default:
				if u.AttemptID != o.ID {
					return bad
				}
				if d.Status != "sending" && d.Reason == u.Action && (u.ReplyID == nil || *u.ReplyID == d.ReplyID) {
					return nil
				}
				if d.Status != "sending" && (d.Status != "uncertain" || u.Action != "receipt_verified") {
					return bad
				}
			}
		} else if !preflight && u.Action != "claim" && u.Action != "audience_revoked" {
			return bad
		}
		if !found || u.Action == "claim" {
			o, err = q.CreateDeliveryOperation(ctx, db.CreateDeliveryOperationParams{ID: u.AttemptID, SessionID: sid, RunID: &rid, Kind: kind, PreviousAt: o.CreatedAt})
			if err != nil {
				return err
			}
			*d = session.DeliveryAttempt{AttemptID: o.ID, PartID: u.PartID, Part: u.Part, Parts: u.Parts}
		}
		d.Reason = u.Action
		switch u.Action {
		case "claim":
			d.Status, d.Reason = "sending", "send_unconfirmed"
			o.AttemptedAt = new(time.Now().UTC())
			out.Send = true
		case "receipt_verified":
			d.Status, d.ReplyID = "confirmed", *u.ReplyID
		case "send_unconfirmed":
			d.Status = "uncertain"
		default:
			d.Status = "failed"
		}
		o.Status = d.Status
		o.Result, err = json.Marshal(d)
		if err != nil {
			return err
		}
		return SaveOperation(ctx, tx, &o)
	}
}
