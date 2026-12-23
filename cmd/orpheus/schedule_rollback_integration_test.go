//go:build integration

package main

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/secret"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/testutil"
)

func TestScheduleRollbackHistory(t *testing.T) {
	restoreLogging(t)
	ctx := t.Context()
	pool := testutil.Database(t)
	dsn, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	params := dsn.Query()
	params.Set("search_path", pool.Config().ConnConfig.RuntimeParams["search_path"])
	params.Set("default_transaction_read_only", "on")
	dsn.RawQuery = params.Encode()
	key := base64.URLEncoding.EncodeToString(make([]byte, 32))
	cipher, err := secret.New(key)
	if err != nil {
		t.Fatal(err)
	}
	witness := strings.Repeat("w", 40)
	root := t.TempDir()
	dir := filepath.Join(root, "first")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(dir, name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const profile = `[templates.codex]
[profiles.default]
harness = "codex"
model = "fixture"
[profiles.default.auth]
mode = "api_key"
api_key_env = "OPENAI_API_KEY"
`
	write(dir, "orpheus.toml", profile)
	tenant := tenantSettings{Database: dsn.String(), Encryption: key, APIKeys: []string{strings.Repeat("a", 40)},
		IssuerKeys: map[string]string{"ROLLBACK_TEST_WITNESS": witness}}
	marshal := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	write(dir, "settings.json", string(marshal(tenant)))
	t.Setenv("ORPHEUS_CONFIG_FILE", filepath.Join(dir, "orpheus.toml"))
	t.Setenv("ENV_ENCRYPTION_KEY", key)
	t.Setenv("ROLLBACK_TEST_WITNESS", witness)
	t.Setenv("DATABASE_URL", dsn.String())
	expectRollback(t, true)
	expectRollback(t, true, root)

	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	sid, rid := uuid.New(), uuid.New()
	exec("INSERT INTO sessions(id,configuration,slot_reserved,allow_multiple_runs,next_run_number) VALUES ($1,'{}',false,true,2)", sid)
	exec("INSERT INTO runs(id,session_id,number,status,finished_at) VALUES ($1,$2,1,'completed',now())", rid, sid)
	stamp := time.Now().UTC().Add(-48 * time.Hour)
	author := agentcontract.Principal{Namespace: "telegram:dm", ID: "10", PrincipalID: "21"}
	provider := servicecredentials.Config{Protocol: agentcontract.Version, Endpoint: "https://provider.invalid", SecretEnv: "ISSUER",
		TokenFile: "~/.kord/run.token", AudienceEndpoint: "https://witness.invalid", AudienceSecretEnv: "ROLLBACK_TEST_WITNESS"}
	makeGrant := func(source string) servicecredentials.State {
		t.Helper()
		a := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: "mark", Author: author,
			Readers: []agentcontract.Principal{author}, Audience: agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelType: "telegram-private", ChannelID: "10", Complete: true},
			Delivery: agentcontract.Route{Connector: "telegram", Source: source, Chat: "10", Thread: "thread", Message: "100"},
			Text:     "private assignment", Confirmation: agentcontract.Confirmation{ObservedAt: stamp}}
		if err := a.Seal(witness); err != nil {
			t.Fatal(err)
		}
		grant := servicecredentials.Grant{CredentialID: "test", AccessToken: "private", ScopeKey: "scope", ExpiresAt: stamp.Add(time.Minute), RunExpiresAt: stamp.Add(10 * time.Minute)}
		return servicecredentials.State{RetainedAssignment: true, Context: session.AccessContext{
			InvocationID: a.InvocationID, Assignment: new(json.RawMessage(marshal(a))), ContextObservedAt: stamp,
			Subject: session.AccessSubject{Namespace: author.Namespace, ID: author.ID}, ScopeContext: session.AccessScopeContext{"large": json.RawMessage("9007199254740993")}},
			Entries: map[string]servicecredentials.Entry{"kord": {Config: provider, Grant: grant}}}
	}
	save := func(id uuid.UUID, state servicecredentials.State, raw string) {
		t.Helper()
		sealed, err := cipher.EncryptCredentials(sid, id, raw)
		if err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO run_service_credentials(run_id,invocation_id,access_context,scopes,ciphertext,revoked_at)
		      VALUES($1,$2,$3,$4,$5,now()) ON CONFLICT(run_id) DO UPDATE SET
		      invocation_id=excluded.invocation_id, access_context=excluded.access_context,
		      scopes=excluded.scopes, ciphertext=excluded.ciphertext, revoked_at=now(),
		      schedule_cleanup_retry_at=NULL, revocation_retry_at=NULL`,
			id, state.Context.InvocationID, marshal(state.Context), marshal(state.Scopes()), sealed)
	}
	ordinary := makeGrant("bot")
	legacy := ordinary
	legacy.RetainedAssignment = false
	save(rid, legacy, string(marshal(legacy)))
	expectRollback(t, true)
	plain := legacy
	plain.Context.Assignment = nil
	withoutAssignment := plain.Entries["kord"]
	withoutAssignment.Config = servicecredentials.Config{Endpoint: "https://provider.invalid", SecretEnv: "ISSUER", TokenFile: "~/.kord/run.token"}
	plain.Entries = map[string]servicecredentials.Entry{"kord": withoutAssignment}
	save(rid, plain, string(marshal(plain)))
	expectRollback(t, true)
	plain.ScheduleProof = &servicecredentials.ScheduleAdmissionProof{Version: 2}
	save(rid, plain, string(marshal(plain)))
	expectRollback(t, false)
	raw := string(marshal(ordinary))
	save(rid, ordinary, raw)
	expectRollback(t, true)
	expectRollback(t, true, root)
	t.Setenv("ROLLBACK_TEST_WITNESS", strings.Repeat("x", 40))
	expectRollback(t, false)
	expectRollback(t, true, root) // Only the tenant's own witness is authoritative.
	t.Setenv("ROLLBACK_TEST_WITNESS", witness)

	// A second source must not silently reuse the first database or be skipped.
	otherDir := filepath.Join(root, "second")
	if err := os.Mkdir(otherDir, 0700); err != nil {
		t.Fatal(err)
	}
	write(otherDir, "orpheus.toml", profile)
	tenant.APIKeys = []string{strings.Repeat("b", 40)}
	write(otherDir, "settings.json", string(marshal(tenant)))
	expectRollback(t, false, root)
	tenant.Database = "postgres:///fixture?host=" + url.QueryEscape(filepath.Join(otherDir, "absent-socket"))
	write(otherDir, "settings.json", string(marshal(tenant)))
	expectRollback(t, false, root)
	if err := os.Rename(otherDir, filepath.Join(t.TempDir(), "outside")); err != nil {
		t.Fatal(err)
	}
	expectRollback(t, true, root)

	for _, field := range []string{`"schedule_proof":null`, `"schedule_proof":{"version":2}`,
		`"schedule_origin_scripts":{}`, `"schedule_proof":{},"schedule_proof":null`,
		`"Schedule_Proof":{}`, `"unknown":true`, `"context":{}`} {
		save(rid, ordinary, "{"+field+","+raw[1:])
		expectRollback(t, false)
	}
	for _, field := range []string{`"schedule_text":null`, `"schedule_text":{}`, `"source":"other"`} {
		ambiguous := ordinary
		a := string(*ordinary.Context.Assignment)
		ambiguous.Context.Assignment = new(json.RawMessage("{" + field + "," + a[1:]))
		save(rid, ambiguous, string(marshal(ambiguous)))
		expectRollback(t, false)
	}
	for _, change := range []string{
		"access_context=access_context-'assignment'", "access_context=jsonb_set(access_context,'{assignment,delivery,source}','\"other\"')",
		"invocation_id=gen_random_uuid()", "ciphertext='private-corrupt'", "scopes='{}'",
		"revoked_at=NULL", "revocation_retry_at=now()+interval '1 hour'", "schedule_cleanup_retry_at=now()+interval '1 hour'",
	} {
		save(rid, ordinary, raw)
		exec("UPDATE run_service_credentials SET " + change)
		expectRollback(t, false)
	}
	save(rid, ordinary, raw)
	second := uuid.New()
	exec("UPDATE sessions SET next_run_number=3")
	exec("INSERT INTO runs(id,session_id,number,status,finished_at) VALUES ($1,$2,2,'completed',now())", second, sid)
	expectRollback(t, false)
	other := makeGrant("different-source")
	save(second, other, string(marshal(other)))
	expectRollback(t, false)
	next := makeGrant("bot")
	save(second, next, string(marshal(next)))
	expectRollback(t, true)
	changed := makeGrant("bot")
	entry := changed.Entries["kord"]
	entry.Grant.ScopeKey = "other"
	changed.Entries["kord"] = entry
	save(second, changed, string(marshal(changed)))
	expectRollback(t, false)
	save(second, next, string(marshal(next)))
	protected := ordinary
	protected.ScheduleProof = &servicecredentials.ScheduleAdmissionProof{Version: 2, SessionID: sid, RunID: rid, Path: "/api/v1/sessions", Source: "bot"}
	save(rid, protected, string(marshal(protected)))
	expectRollback(t, false, root)
	expectRollback(t, false)
	save(rid, ordinary, raw)
	exec("ALTER TABLE run_service_credentials RENAME TO inaccessible")
	expectRollback(t, false)
	expectRollback(t, false, root)
}
