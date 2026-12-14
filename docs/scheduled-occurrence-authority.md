# Scheduled occurrence authority

The scheduler path is separate from interactive schedule editing and Provider
run authority. No public API exposes these operations. The two optional Unix
listeners are off by default. Provision one per tenant and purpose: Space
owns dispatch and reconcile; Box reads terminal proofs. Neither listener uses a
model field, a general Core API key, or an expired interactive run bearer to
select its tenant. This path does not grant a scheduled run corporate credentials.

## Space dispatch

Space precommits the exact intent, signature, request path, idempotency key and
Core body so retries do not need to rebuild them. Use mutually authenticated
TLS over the tenant's
Space Unix socket at `/internal/v1/schedule-occurrences/dispatch`. Reconciliation
uses `/internal/v1/schedule-occurrences/reconcile`, the same intent and signature,
and a new request ID and challenge; it **never creates** a session or run. A
missing row, timeout, non-200 or unknown response is not proof of failure.

All requests have `Content-Type: application/json` with no parameters, no query,
`Authorization`, or content encoding. Exact paths only. The wrapper is defined
in [OpenAPI](../api/run-authority.yaml), up to 3 MiB. Both `intent` and
`request_body` are unpadded base64url without line breaks; the decoded intent
is up to 4 KiB, and the decoded request up to the smaller of 2 MiB and the
Core tenant's normal `MAX_REQUEST_BYTES` (default 1 MiB). Reconcile does not
carry `request_body`. Use a fresh RFC 4122 UUIDv4 and 32 random bytes for each
HTTP request; encode the nonzero challenge as 64 lowercase hex characters.

The immutable JSON intent contains exactly these fields:

```text
schema (scheduled_occurrence_intent.v1), key_id, tenant_id,
space_deployment_id, dispatch_epoch, schedule_id, occurrence_id,
owner_id, owner_generation, workspace_id, instance_id, runtime_agent_id,
generation_id, policy_agent, deployment_id, operator_binding_id,
registration_id, registration_digest, target_digest, scheduled_at,
dispatch_revision, nonce, dispatch_not_after, request_path, request_key,
request_sha256
```

Owner generation and dispatch revision are nonnegative JSON integers (int64).
Time values use UTC with exactly six fractional digits; fresh dispatch deadline
is at most one minute ahead (with five seconds of clock tolerance). The durable
intent nonce is a UUIDv4, generated once per intent. Digests are lowercase hex
SHA-256. `request_path` is exactly `/api/v1/sessions` or
`/api/v1/sessions/<canonical UUID>/runs`; `request_sha256` commits the decoded
exact request body; `request_key` is the frozen Core `Idempotency-Key` UUID.
Tenant, Space deployment/restore epoch, owner generation, operator binding,
registration and target are checked against the protected enrollment. Workspace
is a canonical nonzero UUID; the instance, generation, Core deployment and
operator binding IDs are UUIDv4, with distinct instance and generation.

All MACs are hex-encoded lowercase HMAC-SHA256 with independent 32-byte keys:

| Proof | Frame |
| --- | --- |
| `intent_signature` | `orpheus.scheduled-occurrence.intent.v1` + LF + exact intent JSON bytes |
| `X-Orpheus-Scheduled-Occurrence-Request-MAC` | `orpheus.scheduled-occurrence.request.v1` + LF + exact path + LF + exact wrapper JSON bytes |
| `X-Orpheus-Scheduled-Occurrence-Response-MAC` | `orpheus.scheduled-occurrence.response.v1` + LF + exact response JSON bytes |

A successful response is `scheduled_occurrence_accepted.v1`, containing the
exact occurrence and intent digest, Core session/run pair, `accepted_at`, and
the current request ID/challenge. Verify the MAC before parsing, compare all
correlation fields, then persist the accepted pair in Space. The Core ledger
and the run commit or roll back together. The same intent can recover the same
pair, but a conflicting intent/key cannot adopt a public Core acceptance. No
new run starts outside the signed dispatch window. As with ordinary Space
dispatch, a signed prepared intent may already be in flight when a schedule is
paused. There is no cross-service cancellation lock; do not infer no admission
from a timeout, pause or reconcile miss. Core cancellation of an accepted run
blocks its terminal delivery proof but never rewrites which pair was accepted. Core rejects public steering/continuation of
a protected session; a scheduled continuation must match the session's
persisted owner generation, registration, route, and operator execution policy.

### Current status and cancellation

`POST /internal/v1/schedule-occurrences/status` uses the reconcile wrapper, no
request body payload, and the same Space keys; the exact path is part of the
MAC. A signed `scheduled_occurrence_status.v1` response contains the challenge,
request ID, intent digest, exact committed Core session/run pair, current run
status and the nullable `execution_started_at` and `finished_at` timestamps.
Status and admission are read in one read-only database snapshot. Missing,
conflicting and unavailable results are unknown, not terminal; never fall back
to the public Run API for protected scheduling.

`POST /internal/v1/schedule-occurrences/cancel` uses the same no-payload
wrapper. It can only cancel that exact committed occurrence after authenticated
Space enrollment validation, never create a run or choose a caller-supplied run
ID, and returns a freshly signed status. Missing occurrences stay unknown.
Generic Core API keys cannot cancel, steer or continue protected occurrence
runs. Public cancellation of ordinary runs and worker lifecycle/limit stops are
unchanged. This revision exposes no human/admin override; the protected Space
scheduler is the cancellation authority.

## Box terminal proof

Send `POST /internal/v1/schedule-occurrences/terminal` to the tenant's distinct
Box-only mutual TLS socket. The request names the exact occurrence, intent digest and
Core pair already confirmed independently with Space; include the SHA-256 of
the exact UTF-8 bytes of the final answer which Box will send. The positive
`scheduled_occurrence_terminal.v1` response binds the current request ID and
challenge, exact pair, persisted registration and target digests, result
SHA-256, final message ID, terminal timestamp and observation/expiry. No text,
attachments, keys, or grant are returned. This version supports only final
plain-text answers; transformed text, attachments, and non-natural completion
are outside the proof. Fresh Core proof expires after 30 seconds; the Box
request/response MAC keys are independent of every Space or Provider key.

Request header `X-Orpheus-Occurrence-Terminal-Request-MAC` covers
`orpheus.scheduled-occurrence.terminal.request.v1` + LF + exact request body.
Response `X-Orpheus-Occurrence-Terminal-Response-MAC` covers
`orpheus.scheduled-occurrence.terminal.response.v1` + LF + exact response body.
Request/response maximum is 4 KiB. No cached responses or reuse between calls.

Possession of a Core proof is not authorization to deliver. Box must join the
current accepted Space row, active immutable registration and fresh owning
Telegram proof for exact bot/source/chat/topic. An assignment conversation ID
in Core is not a Telegram topic. Box must maintain durable delivery idempotency
at the actual send boundary; no cross-service transaction is implied.

## Operator bootstrap

For `serve-shared`, set `ORPHEUS_SHARED_OCCURRENCE_ROOT` and
`ORPHEUS_SHARED_OCCURRENCE_CONFIG_GID`. Core reads `<root>/<tenant>/occurrences.json`
using the protected operator file reader: root-owned mode 0640, exact group,
no symlinks, no extended ACLs, protected ancestors. For `serve`, use
`ORPHEUS_OCCURRENCE_CONFIG_FILE` and `ORPHEUS_OCCURRENCE_CONFIG_GID` with tenant
ID `single`. Settings have:

- `tenant`: `tenant_id`, `space_deployment_id`, `dispatch_epoch`, `key_id`,
  and `enrollments`. Each enrollment pins the signed schedule, owner and
  owner generation, workspace, instance, runtime agent, generation,
  policy agent, Core deployment, operator binding, registration ID/digest,
  and target digest. It also names exact trusted Core `profile`, `template`,
  and allowed non-credential `services` (none if omitted). Start a new signed
  session when any immutable registration or owner generation changes. Space
  supplies the task message, not `configuration.agent.instructions` or a model
  override; those stay in the trusted profile. An omitted run timeout uses the
  same default as the public API, and an explicit invalid timeout remains invalid.
- `other_private_gids`: required array of distinct canonical positive decimal
  GID strings. It must match the root-provisioned launcher inventory.
- `intent_key_hex`: a single independent key for this tenant's Space intent.
- `space`: `socket_path`, `socket_gid`, `socket_fd_name`, `peer_uid` (the
  effective UID of the connecting Space process as a canonical nonzero decimal
  string), `request_key_hex`, `response_key_hex`, and `tls`.
- Optional `box`: a separate socket, purpose keys and connecting process `peer_uid`,
  with independently enrolled `tls` in the same format.
- `tls`: `ca_path`, `cert_path`, `key_path`, `server_name`, `client_name`, and
  `client_cert_file`. Follow the protected file rules for [Provider TLS](run-authority.md#private-socket-provisioning-disabled-by-default).
  Use a separate self-signed CA and separate directly signed PEM leaf certificates
  for each tenant/purpose. Each leaf has a single exact lowercase DNS SAN and
  one TLS EKU for its role. Core keeps only the client public certificate; the
  client holds its private key and pins Core's exact leaf and hostname. The
  supervisor rejects reused TLS names, paths, and public keys.

Use a trusted supervisor with systemd-compatible activation settings,
root-owned mode 0660 sockets in protected non-symlink directories, distinct
socket groups, and descriptor names starting `run-authority-`. Mount only the
Space socket into Space and the Box socket into Box. Never mount keys or sockets
in workers/sandboxes; only separately provision the expected peer with the
minimum key set. Declare unrelated service-private GIDs in the launcher with
`ORPHEUS_OCCURRENCE_OTHER_PRIVATE_GIDS` (JSON array of decimal strings), from
the root-owned launch unit, and the same set in `other_private_gids` inside
each protected file. Explicit `[]` means the operator verified it is empty;
missing, invalid or mismatched inventory disables occurrence only. Do not
include the occurrence socket groups in that array. Separate Core tenants
may use the same Space deployment/epoch but not the same binding, schedule,
or key; route through distinct sockets and enrollment. Review UID/GID,
mount, and capability boundaries. Reuse of
known keys, groups, paths and descriptors disables conflicting occurrence
configurations. Use the same startup trust model as the private Core listener.
A private listen failure does not alter public readiness or other tenants.

Core checks the connecting process's kernel UID on the accepted Unix connection
and requires TLS 1.3, the exact SNI and ALPN `http/1.1`, pinned leaf possession
in both directions, and no TLS resumption or plaintext fallback. The peer must
complete and verify TLS before sending HTTP, even if a different listener is
rebound at the same path. Do not treat the UID a client sees through
`SO_PEERCRED` as Core's runtime UID: under systemd it may belong to the socket
creator. Keep transport roles and purpose MAC keys separate; the TLS handshake
does not replace the message MAC, intent signature, or nonce.


Rebootstrap enrollment and rotate credentials under an operator-coordinated
drain. Restore/rollbacks require a new fenced Space dispatch epoch; do not
re-enable an old generation if an irreversible send may already have occurred.

### Writer rollout and restore

Keep occurrence listeners disabled until the database fence migration is applied,
all API writers are inventoried, and the mixed-binary CI test passes. Stop and
drain old API writers before enabling protected dispatch, and fence their
activation/restart; do not rely on successful old releases to protect new
occurrence sessions. PostgreSQL rejects legacy attempts to insert a run or a
user message into a protected session or initiate user-request cancellation.
Only authenticated admission/cancellation sets a transaction-local session
matcher; connection reuse cannot retain it. Normal sessions and worker final
messages/limit-driven stops are unaffected. This is a mixed-application-version
fence, not protection against arbitrary SQL access as the database role. Do not
roll back the trigger while an occurrence session remains protected. On restore,
keep both occurrence and delivery disabled until operators reconcile the ledger
with Space and Box and fence the deployment/epoch; a restored snapshot does not
establish that a prior Telegram send did not happen.
