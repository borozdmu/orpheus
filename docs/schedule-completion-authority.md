# Completed scheduled run authority

The existing private Provider mTLS listener exposes `/internal/v1/run-authority/completed`. The public Core Run API and active `/resolve` protocol are unchanged. This read-only operation cannot issue a grant, return a token, mutate a run, or authorize Telegram delivery.

The caller authenticates the exact request with `X-Orpheus-Run-Authority-Request-MAC`, using `orpheus.run-authority.completed.request.v1` + LF + exact JSON bytes. The response uses the existing independent response key with `orpheus.run-authority.completed.response.v1` + LF + exact JSON bytes. Verify against the one pending request UUID and fresh 32-byte challenge, and compare the entire immutable placement and accepted pair. The observation expires after 30 seconds; do not cache it. The [private OpenAPI](../api/run-authority.yaml) contains the exact fields.

Core reads the accepted schedule/body proof, live operator enrollment, final stored answer and actual Kord grant in a read-only database snapshot. The receipt binds `schedule_id`, `occurrence_id`, `session_id`, `run_id`, assignment and invocation, Kord credential ID, SHA-256 of exact stored `ScopeKey` bytes, and exact final answer SHA-256. A natural completed run has no cancellation, stop, or error evidence. Missing, mismatched and unavailable state do not produce a receipt. The response never includes the bearer, raw scope or result text. File and native route authorization are separate.

Opt in only for a paired Provider by setting `schedule_completion_issuer` in the operator-managed Kord credentials config. This pins the logical name for the selected issuer configuration at admission. Provider must independently verify that it is the authenticated original issuer and compare the receipt against its exact immutable grant row and current registration. A caller-provided issuer, raw endpoint, or an environment variable name cannot substitute for that check. These receipts also do not replace the independently accepted Space/Box occurrence and native Telegram delivery proof.

For an eligible natural completion, Core first revokes the token using an authenticated `cleanup_pending` object with schema `schedule-cleanup-pending.v1`. The object is derived from the exact encrypted accepted run, attached Kord grant, owning source, and `intent_sha256` (SHA-256 of exact accepted Core POST bytes). It does not claim the result is deliverable. Core commits `revoked_at` and a durable reconciliation marker after Provider acknowledgement. The marker retries independently of the already-revoked bearer, including after a restart. Pause cleanup and the background revoke sweep share the same operation.

Core sends `completion` only once it can independently revalidate the exact accepted attachment, current enrollment, and durable result. It uses the same deterministic cleanup request UUID as the pending call. A bounded five-second worker clock skew does not turn a natural completion into adverse revocation. Extra skew or unavailable proof stays pending while access remains revoked. A valid routine transition must not erase a separate explicit or legacy/unknown revoke either before or after it. Canceled, failed and ordinary unenrolled runs retain bare `revoke`. Do not infer a disposition from time or from the request UUID.

Typed revoke responses are exactly `{revoked:true,cleanup:"pending"|"confirmed"|"adverse"}`.
A bare `{revoked:true}` is sufficient only for bare revoke. If initial typed
revocation is rejected or no typed acknowledgement is confirmed, Core retries
the same typed request and stable lifecycle UUID. It never writes an adverse
revocation from an ambiguous transport failure. A failed retry leaves the durable
terminal row queued. Once Provider acknowledges `pending`, failed reconciliation
retains the retry marker; `confirmed` or `adverse` retires it, and `adverse`
never authorizes delivery. A zero-row update is checked against the exact local
row and, if already cleared, independently refreshed Provider disposition. A
missing or still-unknown latch is not success and cannot be reopened as pending.

Deploy the paired Provider and all Core workers before enabling the opt-in. Do not mix old workers whose pause sends untyped revoke with a new cleanup writer. The database down migration refuses to discard unresolved reconciliation rows; completion of those rows and operational drain are required to roll back.

This path uses signed #43 admission and independent Space/Box occurrence acceptance; it does not depend on the alternate #42 Core occurrence ledger. Both branches reserve Goose version `00030` and cannot be deployed together as-is. Before a combined release, reconcile migration numbering and deployed history, regenerate sqlc from the combined sources, and run migrations up and down in an isolated PostgreSQL test. Do not rename a migration already applied to a live database.

## Optional group run evidence

Only the private completed read can include `group_run`. It is a sibling of
`completion` in `schedule_completion_response.v1`. The same response MAC
covers the entire envelope, including this optional object. The request,
the nested receipt, both cleanup calls and their retry rules stay unchanged.
A missing object leaves the original observation intact and provides no
evidence for a policy that requires an isolated group run.

Core reads the following facts in the same repeatable-read transaction.

* The signed full-text assignment belongs to a continuous DevKord Telegram
  group or a DevKord or Finance Mattermost group. The signed request created
  a single-run session. Continuations and additional runs are excluded.
* The sandbox contains only `kord`, the run has no extra services or imported
  environment, and only Kord issued a grant. The configured service projection
  has an explicitly empty intersection. Core checks the decrypted Space
  context against the occurrence, generation and delivered input. Only a
  Telegram file job correlated with that same operation and assignment can
  accompany it. No previous index or input files are accepted.
* The operation journal shows one directly confirmed sandbox creation for
  that run and adoption of the exact ID retained by the session. The process,
  newly opened thread, first turn and original input must agree. Legacy
  ownership, ambiguous recovery, replacements and repeated attempts do not
  qualify. Ordinary deletion preserves the ID.

When these checks succeed, `new_session` is true and `services` is exactly
`["kord"]`. `session_config_sha256` is the previously sealed configuration
digest rechecked at completion. `sandbox_id_sha256` hashes the exact UTF-8
bytes of the nonempty sandbox ID without normalization. Both are lowercase
SHA-256 hex. No raw sandbox identifier, environment, bearer or output is added.

These facts describe the recorded execution. Provider must independently
verify the exact operator inventory, image and available sources, the file
and network policy, and the current readers for this result before delivery.
