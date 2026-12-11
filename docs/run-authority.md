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

## Schedule admission anchor (experimental, disabled without provisioning)

A connector may include `schedule_agent_binding` in the signed CreateSession or
CreateRun body. Its `schema` is `schedule-agent-binding.v2`; the required strings
are `workspace_id`, `instance_id`, `generation_id`, `policy_agent`,
`deployment_id`, `operator_binding_id`, `invocation_id` and `assignment_digest`.
The ordinary assignment HMAC covers the exact body, endpoint and idempotency key.
The binding is an assertion, not an operator source. Missing bindings keep normal
admission behavior but cannot authorize a schedule snapshot; present invalid or
unsigned bindings fail admission.

Core reads `ORPHEUS_SCHEDULE_BINDINGS_FILE` and
`ORPHEUS_SCHEDULE_BINDINGS_GID` at each check. The file is a JSON object with
`version: 1` and a `bindings` array. Each entry contains exact strings
`connector`, `source`, `agent`, `workspace_id`, `instance_id`, `generation_id`,
`policy_agent`, `deployment_id`, and `operator_binding_id`. Entries must be
unique by connector/source/agent/workspace, generation and operator binding.
A deployment and connector route may serve multiple workspaces; the signed
workspace and every other tuple field must match the corresponding entry. The file must
be an absolute, root-owned regular file with one link, mode 0640 and the configured
numeric group; all ancestors must be root-owned and not group/world writable.
The Core process must be unprivileged. Symlinks and unsafe or missing files deny.
Provision it out of band from the authoritative operator registry; never copy
values from model input. The operator must fence concurrent replacement and retain
non-reusable generation IDs; rereading a file is not a distributed transaction.

The encrypted run state retains the signed request hash, signature, operator tuple,
provider and session configuration hashes, invocation and run/session IDs. Core
rechecks the current file, signature, config, run and bearer for the local snapshot.
This does not prove current Provider enrollment or rights, and the snapshot has no
production transport. Old binaries and restored databases need an independent
rollout/restore epoch fence before enabling any schedule operation.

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
