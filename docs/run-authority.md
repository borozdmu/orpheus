# Internal run authority: proposed contract

This API is **not wired to a listener and cannot succeed over HTTP in this revision**. The
separate OpenAPI contract is in `api/run-authority.yaml`. It is not part of the
public Orpheus API. The service handler accepts a dedicated tenant-bound key,
never a public Core API key or a browser session. The shipped constructor is not used by the server, and its handler always
returns unavailable after authentication and request validation. There is no
production verifier or successful HTTP stub in this revision. No HTTP 200
adapter exists: the generated 200 model is only a contract, not an implementation.
A store resolver can be exercised with synthetic grant and route verifiers; it must
not be wired to the handler until both real verifiers and tenant-bound service
configuration have been reviewed.

## Schedule admission anchor

Core admission is separate from a schedule rights decision. There is no
Core-to-Provider snapshot transport in this revision.

### Connector request

Send `schedule_agent_binding` with `schema: schedule-agent-binding.v2` in the
final `POST /api/v1/sessions` or `POST /api/v1/sessions/<sid>/runs` JSON body.
The required fields are `key_id`, `workspace_id`, `instance_id`, `generation_id`,
`policy_agent`, `deployment_id`, `operator_binding_id`, `invocation_id` and
`assignment_digest`. Send one canonical nonzero `Idempotency-Key` UUID, then
use `agentcontract.SignScheduleRequest` for the one
`X-Orpheus-Schedule-Request` header. The MAC is lowercase hex HMAC-SHA256 of
`orpheus.schedule.post.v1` + NUL + canonical path + NUL + the UUID's 16 binary
bytes + SHA-256 of the exact request body. Paths with escaping or queries and
duplicate headers or object keys are not accepted. The key is the file bytes
verbatim; do not trim, hex-decode, log, or export it. The API bearer, assignment
signature, and existing retained-assignment envelope are independent checks.
For private-group requests the operator binding uses the **policy group**
audience, never the private delivery chat.

An invalid or incomplete binding denies admission. Requests that omit both
binding and signature are unchanged and cannot become schedule evidence. A
signed CreateRun requires a signed first CreateSession receipt for the same
exact operator binding and current session configuration; an old unsigned
session can still run normally but cannot acquire schedule authority. The
resolved configuration (including encrypted session environment), provider
configuration, invocation, operation, signed raw request hash, compatible
model-only override (if present), and run and session IDs are checked and sealed in the tenant's existing encrypted run
credential transaction. Exact retries return the same acceptance only while
the stored proof still validates. A continued run requires its own new signed
assignment and idempotency key.

A verified schedule continuation against a legacy session (or a session with
an obsolete receipt) returns `409 schedule_session_stale`. Do not retry that
request against the old session. Use a fresh signed `CreateSession` with the
current assignment and a new idempotency key; only after acceptance may the
connector switch its route to the new session. Keep the existing session and
its history on the old access boundary. Automatic Telegram mapping migration or
history transfer is not implemented and must not be assumed: a connector must
handle this recovery explicitly before enabling it for existing conversations.
Never import history into the new session without an independent authorization
for the same audience.

### Operator provisioning

`serve-shared` selects a tenant by its authenticated API bearer. Optional
schedule settings are read only from the protected path
`$ORPHEUS_SHARED_SCHEDULE_ROOT/<tenant-directory>/schedule.json`, with the
numeric `ORPHEUS_SHARED_SCHEDULE_CONFIG_GID`. The file must contain the exact
preconfigured tenant directory name as `tenant_id`; a request cannot select
a tenant or supply a path. Legacy tenant settings never grant schedule authority:

```json
{
  "tenant_id": "tenant-directory",
  "anchor_file": "/opt/orpheus/schedule/anchor.json",
  "anchor_gid": "1520",
  "secrets": {"workspace-a-v1": {"path": "/opt/orpheus/schedule/workspace-a-v1.key", "signer_gid": "2520"}},
  "agent_profiles": {"assistant": "corporate"}
}
```

Single-tenant `serve` takes the same object with `tenant_id` omitted in a
protected file pointed to by `ORPHEUS_SCHEDULE_CONFIG_FILE` and
`ORPHEUS_SCHEDULE_CONFIG_GID`. Workers do not
load this configuration. Only these metadata values may be supplied in the
environment; never export a key or copy it to a sandbox. Each `key_id` needs a
separate non-root `signer_gid`, distinct from every other signer group, every
configured tenant's anchor group, the schedule configuration group, and every
other service-private group in the Core process. In the trusted Core launcher,
set `ORPHEUS_SCHEDULE_PRIVATE_GIDS` to a JSON array of those other private GIDs
as decimal strings. Use `[]` only after confirming there are no other private
groups; a missing or invalid declaration disables schedule admission.

The unprivileged Core verifier needs the approved signer groups. Give each
unprivileged connector only its own key group; preferably give it a separate
UID and mount only its own key read-only in a dedicated namespace. Do not mount
the secrets into worker or sandbox containers. File mode `0640` grants access
to a process given the file's GID, even as a supplementary group. It cannot
protect against foreign group injection, DAC override, or same-UID process
access. Review real UIDs, group memberships, mounts, ACLs and capabilities
before rollout; Core does not attest those process properties.

The chosen agent profile must be from the tenant's
Core profile catalog. This profile map never supplies the workspace/agent
identity: the anchor maps the **exact signed** connector/source/agent/policy
instance/type/channel tuple to the exact workspace and generation, without
inferring identity from a shared slug.

The anchor is a JSON object with `version: 1` and a nonempty `bindings` array.
Each entry contains `connector`, `source`, `agent`, `policy_instance`,
`policy_channel_type`, `policy_channel_id`, `schedule_key_id`, `workspace_id`,
`instance_id`, `generation_id`, `policy_agent`, `deployment_id`, and
`operator_binding_id`. Selectors and key IDs must be unique; a generation or
operator binding ID cannot refer to conflicting identities. Values must come
from the operator registry, not from connector or model assertions. The
`secrets` map must identify exactly the anchor's keys.

The config, anchor and raw key files must be absolute, root-owned regular files
with one link, mode 0640 and the configured group. Schedule provisioning
requires Linux filesystems that can prove the absence of an extended POSIX
access ACL. All ancestor directories must be root-owned and not group/world
writable; symlinks are rejected. Key lengths are 32–4096 bytes. To generate an independent 256-bit key:

```sh
sudo orpheus generate-schedule-key /opt/orpheus/schedule/workspace-a-v1.key 2520 workspace-a-v1 1
```

The generator refuses existing names and prints only key ID and provisioning
epoch. The 64 lowercase hex characters (no newline) are the file bytes, not a
value to decode. Epoch is operator metadata for rollout bookkeeping, not an
automatic distributed fence.

Before enabling a tenant resolver, the Core supervisor checks the effective
HMAC key fingerprints for reuse across all schedule keys and the known process
API, issuer, encryption and environment values. It also checks ownership of
operator binding IDs, generation IDs, and exact `(workspace_id, instance_id)`
pairs across the approved anchors. An instance can have one active generation
and binding; several routes within its tenant may use that same binding.
Different tenants can share a workspace for distinct instances and can share a
deployment. The Provider registry remains authoritative. Only the authenticated
tenant's own approved paths and fingerprints reach its Store. Missing or unsafe files
disable only their tenant's schedule admission. Collisions disable all affected
tenants' schedule admissions without disrupting ordinary API routes.

Coordinate a **separately approved** drain, rotation and restart of Core and
its owning connectors. Retire the old key IDs and never reuse a generation
identifier for a different identity. Replacing files in place is not a live
rotation protocol: a running Core checks its pinned fingerprints and does not
trust replacement content. Create new signed sessions after rotation. Restored
databases and overlapping process generations still need an operator rollout
and restore fence; successful local tests are not rollout evidence.

In disposable Linux CI, after `make generate`, build the Core binary and run
`bash scripts/test-schedule-fixture.sh /absolute/path/to/orpheus "$GITHUB_ENV"`.
The script creates protected synthetic files and exercises the real root-only
key generator. It also executes both directions of a Linux read test: two
connector UIDs in different workspaces of one tenant can read their own key and
cannot read each other's. A second check uses the same synthetic UID with
separate supplementary signer groups and tests denial of reads of another
tenant's key, anchor and config. Neither check grants any foreign access group.
With the fixture environment and test PostgreSQL set,
run the Go suite as the non-root Core test user with the reported supplementary
groups, for example:

```sh
sudo -E setpriv --reuid="$(id -u)" --regid="$(id -g)" \
  --groups="$ORPHEUS_TEST_SCHEDULE_GROUPS" --inh-caps=-all \
  --ambient-caps=-all --bounding-set=-all --no-new-privs \
  "$(command -v go)" test -tags=integration ./cmd/orpheus ./internal/operatorfile ./internal/httpserver
```

Skipping the fixture is not a pass.

## Local classification snapshot (research only)

`SnapshotLocalScheduleAssignment` is a trusted-Go-only local classification of
persisted Core state. `LocalRetained` is only Core's retained flag; `Kind` only
classifies the saved signed assignment. Neither asserts Provider grant status,
current identity, a delivery route or a schedule permission. It compares a presented
bearer to the stored grant, but does not check Provider revocation; challenge echo
is not caller authentication or replay prevention. A bearer does not prove physical
user presence. Never log the request or bearer. The result
contains personal identifiers, separate delivery/policy audiences, actors and
reader identities. Do not log, expose or serialize it. The top-level JSON
marshal rejection is a best-effort guard, not a security boundary: nested values,
alternate types and formatted logging can still disclose personal data. Any
future Provider-only projection needs a separate reviewed bounded codec,
authentication, tenant isolation, challenge ownership and replay control.
Reader bot identifiers are preserved; actor bots are rejected in this research
slice, and Provider must reject reader bots until ownership is freshly verified.
These temporary restrictions do not define final product support.

The snapshot rechecks run state and saved credentials under the session mutation
lock, but the existing credential-revocation update does not take that lock. Thus
local revocation can race after the read; do not treat this snapshot as atomic
revocation proof. It makes no external connector or Provider calls. Private-group
classification is not permission, and future occurrences require new admission.

The request contains untrusted run and invocation identifiers and a sensitive
run capability. Identifiers are lookup hints only, never proof. Credentials must
not appear in URLs, logs, traces, errors, or responses. A successful response
would contain the signed assignment's agent and author, plus the independently
confirmed canonical delivery route (connector/source/chat/thread, **not the
original message**); policy audience is
independent and, for private-group assignments, comes from `private_group.audience`.
The response contains no full assignment, text, attachments, token or readers.
It is not a schedule permission decision, a schedule write authorization or a
future occurrence authorization. A stolen bearer remains a bearer: this endpoint
does not prove physical user presence.

## Required connector route RPC (separate PR)

The existing assignment's `delivery.thread` is not a transport thread: Telegram
stores a conversation UUID there, while forum delivery uses the separate topic ID.
Do not infer a topic from it. **Integration blocker:** an authenticated proof from
the owning connector must bind the invocation, assignment digest, agent, author,
and exact canonical connector/source/chat/topic to the trusted connector journal.
The existing `RunRouteVerificationRequest` lacks agent and author; its fields
cannot establish this binding. The ordinary audience/roster confirmation does not
prove the canonical destination or topic either. There is no approved wire
contract for the missing owner proof: do not infer one from the current in-process
interface or enable the resolver with it. A future joint Core/connector contract
must specify how the owner authenticates and validates all of these fields, how
its proof is bound to the current assignment and journal, and how Core verifies it.

A present empty thread must mean an explicitly confirmed no-topic route; missing
or null is unknown. Unknown, unsupported, stale, changed, or ambiguous routes
deny. The response must not contain text, message, token or full assignment. A
request nonce binds each response, but does not establish freshness. Core checks
at most one minute of age and five seconds of clock skew both on receipt and
again after the other external decisions, then rechecks its stored grant,
assignment and session under the mutation lock. Projection expiry is bounded by
both witness timestamps; this is a point-in-time snapshot, not an atomic lock
on the connector. Recheck route at the actual write/delivery boundary. No
production connector route verifier is present in this revision.

## Required Provider RPC (separate PR)

`session_profile` means the session's immutable authorization/sandbox profile,
not an optional per-run model-only override (which does not change sandbox
settings). The trusted binding must include the complete execution context where
profile names alone are not unique.

Define a dedicated, authenticated `verify_run_grant.v1` Provider operation for
Core. The Core client is selected from tenant-owned server configuration, not
request data. Authentication must identify and bind the Core tenant, service and
Provider; protect in transit with mutually authenticated TLS or an equivalently
isolated authenticated channel. No environment proxy, redirects, request-controlled
URLs, permissive decoding, or unbounded bodies/timeouts. Do not log either service
or run credentials. No fallback to `native.authorize`, a token hash comparison,
or the schedule permission RPC. The existing private `native.authorize` returns
full policy scope/context and does not provide the required Core-facing identity,
service, lifetime and audience-purpose contract.

Request: `{schema, request_id, credential, service, invocation_id,
assignment_digest, purpose, agent, session_profile}`; purpose is exactly
`run_authority`. All fields are assertions to verify, never proof and never a
way to select tenant. Provider must verify the token hash against its own active
record, revoke and both expiry limits, issuance binding and assignment digest,
its caller's Core identity and service. The proposed response echoes agent and
session profile as correlation assertions, **not proof** of their binding to the
execution. Current Provider has no such proof; the tenant-owned Core allowlist is
a provisional additional check, not a substitute for a reviewed, authoritative
execution binding. On success return exactly `{schema,
request_id, invocation_id, credential_id, assignment_digest, service, agent,
session_profile, expires_at, run_expires_at, verified_at}`. No token, scope, task,
route, text, or policy data in the response. Unknown fields, identity mismatches,
unsupported purpose, ambiguous matching, non-corporate or incomplete grants,
errors or unavailable checks deny. `verified_at` is Provider-generated after
its final check, not copied from the request. Core accepts at most one minute of
age and five seconds of future clock skew, and repeats this check after all
external calls. This bound does not promise atomicity with later revocation. Reconfirm after external calls before its
transaction returns. Retained grants, including private-group grants, need explicit
purpose-specific support; current admission limits retained permissions to a
particular agent, and current schedule permission work denies retained grants.
The resolver denies retained and private-group assignments until Provider supports
their schedule-purpose contract. The private-group fixture tests denial, not
end-to-end authorization. Provider must document whether revocation can race after the
response: no cross-service distributed atomicity is claimed.

Core then checks returned fields against its persisted, decrypted grant, compares
the presented token in constant time against that grant, verifies the signed
assignment, the owning connector's fresh witness and its separate canonical route
proof, and re-reads all authority
under the session mutation lock. Reject terminal/cancelled runs, locally revoked
credentials, changes of assignment/grant/config/identity or expired grants. A
lease extensions across one or more services are accepted only when every other
grant field and all other state remain unchanged; the output retains the shorter observed expiry. Limit
projection expiry to the earliest of both grant lease/absolute deadlines and the
Provider decision, connector route proof and audience witness lifetimes. Return
the projection only after the transaction succeeds.
A fresh Provider check is required for every operation: a projection is not a
standalone reusable capability. Recheck permissions in Provider separately and
bind the final operation to the authorized identity, agent and exact route.

The verifier must not recursively deadlock if Provider calls Core's existing
`ConfirmInvocation`. No remote call may run while holding the session mutation
lock. Resolve cancellation, renew/revocation and tenant isolation with synthetic
multi-service race tests, including private-group identity and route substitution,
before enabling any listener. Configure a separate per-tenant listener/key mapping;
reject duplicate keys, cross-tenant routing, public keys and request-chosen tenants.
Do not enable on the ordinary public listener. The resolver requires an
operator-owned tenant agent-to-profile allowlist in addition to verifier assertions;
this revision has no production loader for that configuration. Key collision
checks are meaningful only when the future tenant router supplies the complete
public and other-tenant key sets; there is no production router here. The resolver
requires a verifier, but no real verifier exists and the proposed verifier
cannot itself prove the execution-profile binding.
The ordinary assignment signature does not cover the full Core create-session
envelope. The connector's current witness verifies the workflow agent, but not
Core's stored profile. Define and verify a trusted agent-to-execution binding
before any caller can treat this projection as authoritative. Rollout requires security review, shared fixtures,
a real Provider implementation, and Gateway integration.
