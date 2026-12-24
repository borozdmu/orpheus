package store

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

func storedFileScriptSource(record SessionRecord, old servicecredentials.State) (agentcontract.Assignment, bool) {
	if old.Context.Assignment == nil || record.ExternalKey == nil || record.Namespace == nil {
		return agentcontract.Assignment{}, false
	}
	prior, err := agentcontract.Decode(*old.Context.Assignment)
	route := prior.Delivery
	if err != nil || prior.InvocationID != old.Context.InvocationID || !strings.HasPrefix(*record.Namespace, route.Connector+"/") {
		return prior, false
	}
	switch route.Connector {
	case "telegram":
		return prior, *record.ExternalKey == route.Thread
	case "mattermost":
		return prior, *record.ExternalKey == route.Source+":channel:"+route.Chat+":thread:"+route.Thread
	}
	return prior, false
}

// Match the route already confirmed for this session. A new message, author
// or invocation in the same conversation need not repeat the preceding one.
func sameFileScriptSource(record SessionRecord, old, next servicecredentials.State) bool {
	prior, ok := storedFileScriptSource(record, old)
	if !ok || next.Context.Assignment == nil {
		return false
	}
	task, err := agentcontract.Decode(*next.Context.Assignment)
	if err != nil || task.InvocationID != next.Context.InvocationID || task.Agent != prior.Agent || (old.RetainedAssignment || task.RetainsPermissions()) && !next.RetainedAssignment {
		return false
	}
	route := task.Delivery
	return route.Connector == prior.Delivery.Connector && route.Source == prior.Delivery.Source &&
		route.Chat == prior.Delivery.Chat && route.Thread == prior.Delivery.Thread
}

func (record *SessionRecord) fileScriptConnector() string {
	if record == nil || record.Namespace == nil || record.ExternalKey == nil {
		return ""
	}
	connector, workflow, _ := strings.Cut(*record.Namespace, "/")
	if workflow == "" || (connector != "telegram" && connector != "mattermost") {
		return ""
	}
	return connector
}

// Reject an unapproved program before asking any provider for credentials.
func (s *Store) prepareFileScripts(record *SessionRecord, change session.FileScripts) (session.HooksConfiguration, error) {
	connector := record.fileScriptConnector()
	if connector == "" {
		return session.HooksConfiguration{}, session.Problem(403, "file_scripts_denied", "A connector session is required.")
	}
	return s.Profiles.RefreshSessionScripts(*record.Namespace, record.Configuration.Public, change)
}

// Admission owns the row lock and has excluded all non-terminal runs. Recheck
// the effective bytes in case a competing run committed during issuance.
func refreshFileScripts(ctx context.Context, tx pgx.Tx, record *SessionRecord, previous, hooks session.HooksConfiguration) error {
	current := record.Configuration.Public.Hooks
	if current.BeforeRun == nil || current.AfterRun == nil || *current.BeforeRun != *previous.BeforeRun || *current.AfterRun != *previous.AfterRun {
		return session.Problem(409, "file_scripts_changed", "The session's file scripts changed during admission.")
	}
	record.Configuration.Public.Hooks.BeforeRun = hooks.BeforeRun
	record.Configuration.Public.Hooks.AfterRun = hooks.AfterRun
	return db.New(tx).RefreshSessionFileScripts(ctx, db.RefreshSessionFileScriptsParams{ID: record.ID, BeforeRun: *hooks.BeforeRun, AfterRun: *hooks.AfterRun})
}
