package store

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// ScheduleRollbackSafe only classifies the saved grants. The installer holds
// admission closed and checks for concurrent work around this snapshot.
func (s *Store) ScheduleRollbackSafe(ctx context.Context) bool {
	review := errors.New("schedule rollback needs review")
	err := s.Snapshot(ctx, func(tx pgx.Tx) error {
		q := db.New(tx)
		pending, err := q.ScheduleRollbackUnsettled(ctx)
		if err != nil || pending == nil || *pending {
			return review
		}
		var cursor db.ScheduleRollbackGrantsParams
		var origin grantSource
		var scopes json.RawMessage
		for {
			rows, err := q.ScheduleRollbackGrants(ctx, cursor)
			if err != nil {
				return review
			}
			if len(rows) == 0 {
				return nil
			}
			for _, row := range rows {
				source, ok := s.ordinaryGrant(row.SessionID, row.RunServiceCredential)
				if !ok {
					return review
				}
				if row.SessionID != cursor.AfterSession {
					origin = source
					scopes = row.RunServiceCredential.Scopes
					cursor.AfterSession, cursor.AfterNumber = row.SessionID, 0
				}
				if row.Number != cursor.AfterNumber+1 || source != origin || !jsonEqual(scopes, row.RunServiceCredential.Scopes) {
					return review
				}
				cursor.AfterNumber = row.Number
			}
		}
	})
	return err == nil && ctx.Err() == nil
}

type grantSource struct {
	agent, connector, source, chat, thread string
}

// ScheduleProof is sealed even for a protected conversation with no scheduled
// text. Neither the public assignment nor retention alone identifies that case.
func (s *Store) ordinaryGrant(sid uuid.UUID, row db.RunServiceCredential) (grantSource, bool) {
	var source grantSource
	if sid == uuid.Nil || row.RunID == uuid.Nil {
		return source, false
	}
	raw, err := s.Cipher.DecryptCredentials(sid, row.RunID, &row.Ciphertext)
	if err != nil {
		return source, false
	}
	var state servicecredentials.State
	if jsonv2.Unmarshal([]byte(raw), &state, jsonv2.RejectUnknownMembers(true)) != nil ||
		state.ScheduleProof != nil || state.OriginScripts != nil || len(state.Entries) == 0 ||
		state.Context.Validate() != nil || state.Context.InvocationID != row.InvocationID {
		return source, false
	}
	// The writer omits absent optional fields. Reject explicit nulls and
	// compare the projections as JSONB, including provider-owned numbers.
	sealed, err := json.Marshal(state)
	if err != nil || !jsonEqual(sealed, json.RawMessage(raw)) {
		return source, false
	}
	access, err := json.Marshal(state.Context)
	if err != nil || !jsonEqual(access, row.AccessContext) {
		return source, false
	}
	scopes, err := json.Marshal(state.Scopes())
	if err != nil || !jsonEqual(scopes, row.Scopes) {
		return source, false
	}
	var assignment agentcontract.Assignment
	if a := state.Context.Assignment; a != nil {
		assignment, err = agentcontract.DecodeScheduleAssignment(*a)
		var fields map[string]json.RawMessage
		if err != nil || json.Unmarshal(*a, &fields) != nil || fields["schedule_text"] != nil {
			return source, false
		}
		route := assignment.Delivery
		source = grantSource{assignment.Agent, route.Connector, route.Source, route.Chat, route.Thread}
	}
	verified := false
	for code, entry := range state.Entries {
		g := entry.Grant
		if code == "" || entry.Config.Validate() != nil || g.ScopeKey == "" || g.CredentialID == "" ||
			g.AccessToken == "" || g.ExpiresAt.IsZero() || g.RunExpiresAt.Before(g.ExpiresAt) {
			return source, false
		}
		if entry.Config.Protocol == agentcontract.Version {
			if s.CredentialClient.VerifyHistoricalAssignment(entry.Config, assignment) != nil {
				return source, false
			}
			verified = true
		}
	}
	return source, verified == (state.Context.Assignment != nil) &&
		(!state.RetainedAssignment || assignment.RetainsPermissions())
}
