# Internal schedule run authority

The Provider-only endpoint is available on an optional, dedicated Unix listener
for each configured Core tenant. It is not mounted on public or system HTTP.
See [the OpenAPI contract](../api/run-authority.yaml). A successful response
is a point-in-time Core assertion, **not** a schedule permission, write
authorization, transport-native destination proof, or future occurrence grant.

## Schedule admission anchor

Core admission is separate from the Provider's current schedule rights decision.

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
  "$(command -v go)" test -tags=integration,schedulefixture ./cmd/orpheus ./internal/operatorfile ./internal/httpserver
```

Skipping the fixture is not a pass.

## Provider transport

Make one `POST /internal/v1/run-authority/resolve` directly over the tenant's
Unix socket. Exact path only; no query, proxy, redirect, Authorization header,
content encoding, or media parameters. Send `Content-Type: application/json`
and one `X-Orpheus-Run-Authority-Request-MAC` header. The MAC is lowercase hex
HMAC-SHA256 with the independent 32-byte request key over ASCII
`orpheus.run-authority.request.v1` + LF + the exact body bytes (16 KiB max).

Provider chooses its Core route from its trusted issuer-side inventory,
never a model input, agent slug, request workspace, or unverified token claim.
Generate a new RFC 4122 UUIDv4 `request_id` and nonzero private random 32-byte
`challenge` (lowercase hex) within the call. Purpose is `schedule_assignment`.
Take `invocation_id`, `credential_id` and `assignment_digest` from the exact
current Provider issuance; send the presented run bearer in `credential`.
The request must not be logged, traced, forwarded or exposed to the model.

On 200, authenticate the exact bounded body (at most 1 MiB) against the single
`X-Orpheus-Run-Authority-Response-MAC` header before parsing `schedule_assignment.v2`.
Use the independent response key, lowercase hex HMAC-SHA256, and ASCII
`orpheus.run-authority.response.v1` + LF + the exact response bytes. Treat any
non-200, duplicate fields, MAC failure, or unsupported schema as denial.
Check request ID, challenge, purpose, invocation, credential ID and assignment
digest against the pending check; check exact operator tuple against current
Provider enrollment independently. Do not retry with the old challenge, cache,
forward or reuse the response. A captured signed body cannot satisfy a new
challenge. Core does not store challenges: replay of an authenticated request
can only cause another current lookup; it is not replay protection at the
Provider operation boundary. The Provider owns and consumes challenge state
within the one local operation, not on model instructions.

`observed_at` and `expires_at` are UTC with exactly six fractional digits. The
expiry is the earliest of one minute after observation, the lease and absolute
run deadlines, and the original signed assignment's freshness bound. Provider
must impose a short in-flight request timeout, validate time, and recheck its
own revocation/authorization state at the operation boundary. The running
session lock and share lock on the persisted grant row order the snapshot with
Core cancellation, token replacements and local revocation; state can change as
soon as the transaction completes. There is no distributed lock with Provider
or with a connector, and no reusable proof is issued. A bearer does not prove
physical presence.

`delivery` and `policy` are separate signed audiences/readers/actors. For a
private-group assignment the private chat is on the delivery side and the
retained group is on the policy side. `operator_binding` comes from the exact
Core signed admission receipt and root-owned enrollment anchor, never caller
selection. `delivery_route` is only the signed assignment's connector/source/chat/
thread coordinates, excluding message ID. The thread is a required string and
can be empty. **Neither an empty value nor a Telegram conversation UUID proves
a forum topic or its absence.** Write/delivery code must obtain an independent,
current transport-native route from the owning connector. Core does not contact Provider or the connector from this
snapshot handler. Provider rechecks identity, active grant, audience and policy
independently. No bearer, scope, prompt, message or attachments are returned.
Treat the snapshot's actor/reader IDs as private server data.

### Private socket provisioning (disabled by default)

In the protected `schedule.json` for a tenant (or the protected single-tenant
file), add `run_authority` with these keys:

| Field | Provisioned value |
| --- | --- |
| `socket_path` | Absolute path of this tenant's filesystem Unix listener |
| `socket_gid` | Nonzero decimal string for the dedicated Provider socket group |
| `socket_fd_name` | Activation name, e.g. `run-authority-mark` |
| `request_key_hex` | Independent random 32 bytes encoded as lowercase hex |
| `response_key_hex` | Another independent random 32 bytes encoded as lowercase hex |

Only trusted Core supervisor and the intended Provider may receive the keys;
Provider receives only its tenant's pair in its own protected config, not the
Core tenant tree. Decode the hex first for this MAC protocol (unlike the
connector purpose-key file). Do not export keys in process environment, mount
into sandboxes or reuse public, issuer, admission or another tenant's key.
Inventory validation rejects duplicate sockets, descriptor names, socket GIDs
and keys, as well as collisions with known keys and service-private groups.
Use isolated UIDs/GIDs and mount only the selected tenant's socket to Provider.
Check capability and group assignments outside the app. A wrong or absent
configuration does not stop public or system HTTP or permit a fallback. If an
active private listener stops unexpectedly, Core closes that tenant's authority
connections and logs a redacted tenant-scoped warning. Public readiness and
other tenants' listeners are unchanged.

Use a trusted Linux supervisor to pass the already-listening root-owned socket
as a systemd-compatible activation descriptor, with `LISTEN_PID`, `LISTEN_FDS`
and `LISTEN_FDNAMES` set by the launcher (not caller/agent data). Example for
one systemd `.socket` attached to the unprivileged Core service:

```ini
[Socket]
ListenStream=/run/orpheus/run-authority-mark.sock
FileDescriptorName=run-authority-mark
SocketUser=root
SocketGroup=orpheus-provider-mark
SocketMode=0660
DirectoryMode=0755
Service=orpheus-core.service
```

Each shared tenant requires a distinct socket and name in the service's
activation set. The process verifies the exact path, listening Unix stream
FD, root owner, group, file mode and absence of an extended ACL. The path's
ancestors must be non-symlink root-owned non-writable directories. No TCP
fallback, socket creation by an agent, or dynamic tenant discovery exists.
For container launch, explicitly preserve the activation descriptors and
protected path inside Core; mapping a file path alone does not pass a listening
FD. Rotate both keys and restart the authorized Provider and Core under an
operator-coordinated drain. Missing/invalid settings leave the resolver closed.

The `schedule-authority` CI job uses isolated synthetic PostgreSQL schemas,
Linux operator-owned files and a Unix socket. It fails on missing fixtures;
ordinary and private-group HTTP 200 cases verify both MAC and persisted data.
It also tests wrong tenant keys/routes, borrowed/revoked/cancelled grants,
forged/legacy receipts and rejection on public HTTP.
