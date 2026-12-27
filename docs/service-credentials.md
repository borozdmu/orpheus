# Temporary service credentials: experimental provider

A provider confirms its own data scope and issues a short-lived bearer for one
invocation. Orpheus manages admission, encryption, renewal and the sandbox token
file. Data-specific access rules belong to the provider. Connectors collect trusted
context and choose who may send further input. This mechanism does not enable a
workflow or connect a production channel by itself.

## Configuration and provider projection

```toml
[services.kord]
name = "Kord"
description = "Meetings and data available to the channel audience"

[services.kord.provider]
endpoint = "https://provider.example/api/v1/agent-credentials"
secret_env = "KORD_PROVIDER_CORE_KEY"
context_fields = ["subject", "scope_context", "context_observed_at"]
token_file = "~/.kord/run.token"
```

`context_fields` selects any subset of the three supported fields, including an
empty subset. Duplicate or unsupported names are rejected. Every issue request
always contains `operation`, a fresh `request_id`, `service` and `invocation_id`;
it adds only the configured context fields. `allowed_input_subjects`, prompts,
message metadata, model output and retrieved data are never projected from other
request fields. With all three fields selected, the Kord issue wire contract is
unchanged.

`scope_context` is shared minimal trusted context, not a container for prompts,
retrieved data or secrets intended for one provider. Selecting it forwards the
whole object; providers sharing a run must be permitted to receive that object.
Orpheus does not inspect provider-specific keys or derive permissions from them.

The server secret must contain at least 32 bytes and is available only to the API
and worker. It is excluded from sandbox environment selection, even if it appears
in an environment allowlist. Providers require HTTPS; redirects and environment
proxies are disabled. Responses are limited to 64 KiB and requests to ten seconds.
Provider error bodies are not returned to clients. Configuration fixes the token
path as `~/.<service>/run.token`; provider responses cannot choose paths, commands
or environment variables.

Select protected services in `configuration.sandbox.services` so hooks and the
model can use the token file. Run-level `services` are available only to hooks and
reject providers. Existing `env_from` services keep their behavior. The pilot uses
`run_timeout_seconds: 1200`.

A provider can opt in to receiving the codes of other services selected for the same
run with `project_services = ["source-a", "source-b"]`. Core intersects this
server-configured list with the sandbox and current run services and sends a
sorted `selected_services` array on issuance. An empty array means none of the
configured services were selected. Other issuers retain their original payload.
The sandbox cannot supply this field through its access context.

During migration, a service with an existing unsigned issuer may additionally
configure `[services.<code>.assignment_provider]` with
`protocol = "corporate-assignment.v1"`, a distinct server credential and the same
token path. Core uses this issuer only for a signed assignment. A failed
confirmation fails the run. Each issuer must independently restrict its own
eligible bindings. The selected issuer remains fixed across renewal and revocation.

## Trusted invocation context

`CreateSession` and `CreateRun` accept `access_context` from callers authenticated
with the server API key:

```json
{
  "invocation_id": "a13d5917-7e7c-47a7-b4db-d8a792222038",
  "subject": {"namespace": "scheduler", "id": "nightly-review"},
  "scope_context": {"repository": "support", "merge_request_iid": 42},
  "context_observed_at": "2026-10-12T09:00:00Z",
  "allowed_input_subjects": [{"namespace": "gitlab", "id": "reviewer"}]
}
```

`subject` identifies the initiating human or service principal. Its namespace and
ID are nonempty, bounded identifiers. `scope_context` is an opaque JSON object,
including an empty object, limited to 1 MiB when serialized. The API preserves
large JSON numbers. No channel, bot, audience or policy-space fields are required:
cron jobs, merge requests, tickets and messaging connectors use the same core
contract. Providers validate their own context and its observation time.

`allowed_input_subjects` is an optional, frozen list of up to 4096 unique
`{namespace,id}` principals permitted to use `SendMessage` during this run. Both
parts must match. An absent or empty list denies every interactive input. The
initiator need not be in this list: a scheduled service can start a run that only
named reviewers may steer. Provider scope, message text and metadata never grant
input authority. Old saved contexts without this explicit list also deny inputs;
there is no fallback to an audience field inside `scope_context`.

## Admission and continuation

Admission first checks for an accepted replay, issues credentials outside the
transaction, then rechecks idempotency, capacity and scope under the normal locks
before atomic persistence. Accepted requests replay while a provider is offline.
One invocation can be accepted only once, even with a different operation key.
Busy or capacity responses do not trigger automatic renewal.

The idempotency fingerprint includes invocation context and input authority.
Nested scope object ordering and equivalent decimal forms are canonicalized
without losing number precision or modifying the object sent to providers.

Continuation compares the complete protected service set, each `scope_key` and
its configured endpoint, server secret binding, token path and context projection.
Projection order is irrelevant; changing its fields requires a new session even
when the provider returns the same scope key. A legacy session without a protected
scope cannot acquire protected credentials under its existing memory. A different
initiator with the same confirmed scope may continue the session.

An incompatible scope returns `409 service_scope_changed`. The connector creates
a clean regular session with the same invocation and excludes prior history and
files. History boundaries and attachment checks remain the connector's concern.

`SendMessage.access_context.input_subjects` supplies the confirmed author of each
message in order. Orpheus checks every author against the run's saved explicit
allowlist, without another issue request or a fresh permission calculation. The
input audit and messages are persisted atomically. Connectors must check authors
before preparing attachments in the sandbox.

## Lifetime and storage

Migration 26 ensures the credential and input-author tables exist. The pilot databases originally created these tables in migration 23. Grants and server
configuration are encrypted using the existing AES-GCM `ENV_ENCRYPTION_KEY`, a
separate encryption domain and session/run bindings. Ordinary database columns
hold only invocation context and scopes. Tokens do not enter public APIs, events,
environment variables or shell commands.

Before hooks run, the worker installs the `0600` token file and a `0400`
`run.json` beside it, in a `0700` directory. Both files must be installed before
hooks or the model start. The metadata contains only:

```json
{
  "schema": 1,
  "run_id": "ba42bfd3-cfae-4397-a117-3038570c84c4",
  "invocation_id": "a13d5917-7e7c-47a7-b4db-d8a792222038",
  "run_expires_at": "2026-11-05T12:20:00Z"
}
```

`run_id` identifies the core run; it is distinct from the provider's invocation.
`run_expires_at` is the provider-confirmed deadline in UTC. The worker preserves
it on recovery. Only a confirmed continuous renewal moves it. Its value is
independent of token file
timestamps, model start time or the execution timeout. There is no renewable lease,
token, credential identifier, user context or scope in this file. A shorter lease
can still expire earlier; the provider and worker continue enforcing it.

Tools can match `run_id` to their connector's current run and refuse a mutation
unless enough time remains for the request and readback. Missing or mismatched
metadata must not be interpreted as an unlimited lifetime. These files are owned
by the sandbox user; the mode prevents accidental edits, not hostile code running
as that same user. Metadata never grants access or replaces provider authorization.

The worker stages both files privately and publishes metadata last. On a partial
replacement, old metadata is removed before the new token becomes visible.
Renewal starts 60 seconds before expiry and preserves the bearer,
credential ID and scope. Fixed runs also retain their deadline. The operation key derives from the
saved lease, so a lost response can be retried. The lease is at most 300 seconds;
the default provider lifetime is at most 1200 seconds.

An ordinary retained Mark Telegram assignment can instead sign `run_window_seconds`
(1201–7200). This is an upper bound from the **original** observation, not a
new lease or a rolling timeout. The connector selects it from the approved role
and chat binding. A new admission still requires a fresh assignment (at most
20 minutes old), the signed request and a current audience witness. The provider
receives the window alongside `retain_assignment` for each selected connection.
Only the admitted assignment can use `active-run.v1` for revalidation after the
admission window. Renewals check the live roster and current rights without
moving the deadline. No extension applies to reports, private group delegation,
parent reads, other roles or unsigned requests. Upgrade the provider, API and
workers before enabling the connector; drain such runs before rolling back.

For fixed runs, at the first model dispatch the worker sets the execution deadline to the
earlier of the configured run timeout and the earliest provider absolute deadline
minus `CANCEL_GRACE_SECONDS` and `WORKER_POLL_SECONDS`. Time spent preparing the
sandbox therefore consumes the original provider lifetime. The full configured
stop window is reserved; if no execution time remains, the worker cancels with
`run_timeout` before dispatch and performs normal cleanup. Renewal, worker restart
and later worker setting changes do not move a saved execution deadline. Runs
without protected services keep their configured timeout.

The reserve allows the existing cancellation path to remove tokens and stop the
model before the absolute boundary. It does not extend access or disable expiry
checks: an already expired lease, including one expired during a worker outage,
still fails closed with `service_credentials_expired`.

The response check tolerates a provider clock up to five seconds ahead, solely
when bounding future timestamps. It preserves all grant timestamps, rejects
expired credentials and never extends the execution deadline. Providers enforce
their own leases. Provider failures leave the existing expiry unchanged; there is
no permanent-key fallback. A renewal that fails with `service_credentials_unavailable`
(timeout, network, 5xx) is retried every 10 seconds while the current lease is
valid; a refusal (`service_access_denied`, `audience_unconfirmed`,
`service_credentials_conflict`) stops the run at once. The worker logs the failed check
(`Service credentials stopped the run`: service, `audience` or `renew`, or `lease`,
and the protocol code) without messages or secrets.

Restart restores the saved grant while valid; it does not issue again under old
model memory. An expired lease stops the sandbox, fails the run with
`service_credentials_expired` and closes the session to further runs. Unconfirmed
model state after that stop cannot continue automatically. Cancellation stops
renewal. Cleanup, cancellation and expiry remove both files before pausing, or delete a single-run
sandbox. For an ordinary invocation, responses and files use its initial rights
snapshot. A protected report can span several invocations under one assignment.

## Verification

Run `make fix gofix check`. This includes API and SQL generation checks, unit and
PostgreSQL integration tests, migration up/down tests, race detection, linters,
vulnerability scans and compilation. Credential tests cover generic cron/MR/ticket
contexts, lossless JSON and canonical replay, frozen namespaced input authority,
empty-list denial, provider projection, encryption, concurrent admission,
accepted replay during provider outage, author/scope/projection changes,
invocation reuse, worker recovery, renewal, expiry and token-file write failures.

Live AgentBox, a real provider and end-to-end connector delivery need separate
acceptance. These core changes do not modify the prototype or GitLab repositories.
The pilot's Go 1.27.2 images, x/net 0.60.0 and related toolchain/dependency updates
address vulnerabilities and Go export-format compatibility found by the normal
checks.

## Continuing a protected report

The receiving connector creates a job from an authenticated original request.
It signs the job UUID, a SHA-256 binding to the original task and delivery route,
the SHA-256 of the exact worker input, and the preceding invocation UUID inside
the corporate assignment. A stage contains one input message. A new user
instruction needs a new assignment.

Each stage starts a dedicated single-run session. The connector applies
`agentcontract.SignReportRequest` to the finished HTTP request. Core checks
`X-Orpheus-Report-Request` against the idempotency key and the exact received
body, including instructions, hooks, files and environment. Input masking
runs after the envelope check.

The first stage presents a null predecessor and goes through normal admission.
The issuer records the resulting rights for the job. Existing jobs first enroll
through this same admission when their connector restores a saved checkpoint.
Core records each signed stage intent before contacting the issuer so that
a lost response or failed local admission can still be cancelled. The intent
contains identifiers, the assignment digest and configuration references.
Each further stage names the last admitted invocation. Core checks its stored
terminal state, author and route. The issuer admits a single successor and
issues a fresh short-lived credential for the original job. Kord asks its
connector for a journal witness on later admissions and grant renewal.
Other services use their ordinary audience confirmation. Retries, renewal
and checkpoint restoration use the job's recorded rights. The issuer still
enforces closure, revocation and availability of the connection.
The receiver may continue from its sealed checkpoint after Core records a
terminal cancellation for `run_timeout` or `token_limit`. Core checks the
predecessor's stored stop request, reason and finish time. If the agent finishes
while the worker is requesting that limit, the predecessor also qualifies when
both completion statuses are recorded, no stop method was used, and the finish
time is at or after the machine stop request. A user's cancellation
during that stop takes precedence. The receiver closes the entire job with
its signed cancellation receipt when the user cancels between stages.

After a confirmed final delivery or explicit cancellation, the connector calls
`POST /api/v1/agent-access/report-job/close` with an `agentcontract.ReportJobClose`
signed by its audience key. Core verifies the receipt against the stored job
and asks the issuer to close it. The connector retries until it receives a
matching acknowledgement. The signed receipt contains the connector, source
and previous invocation from the stage. If cancellation arrives before its
session request, Core records the cancellation under that owner and asks the
issuer to retire the current stage or its named predecessor. A late request
cannot start the cancelled invocation. An intermediate checkpoint leaves the job open.
For uncertain delivery the connector first reconciles its delivery journal.

### Checking a saved report before transfer

A connector that owns a report checks its stored job, assignment, audience, route,
artifact digest and source revision before restoring, uploading or publishing the
artifact. For each transfer it makes a fresh authenticated request to
`POST /api/v1/agent-access/source-read`. The request includes a new request UUID,
the active invocation UUID, its assignment digest, job ID, artifact SHA-256,
provider source ID and revision, the purpose (`restore`, `upload` or `publish`),
and a signature. The signature is lowercase hexadecimal HMAC-SHA256 with the
owning connector's audience key over Go JSON encoding of the following string
array, in order:

    ["orpheus.source-read.v1", request_id, invocation_id, assignment_digest,
     job_id, artifact_sha256, source_id, source_revision, purpose]

Core obtains the credential ID and connector configuration from the stored
invocation. For an enrolled report the issuer checks its active grant and the
named source and revision using the job's recorded rights. Ordinary invocations
use their existing source-access checks. The connector accepts an allow decision only when the returned
request, invocation, assignment digest and material SHA-256 match that exact
transfer. After an uncertain external send the connector reconciles its delivery
journal before attempting another send. A terminal, cancelled or expired run
cannot be used for this check.

### Ordinary Mattermost delivery receipts

Before signing an ordinary Mattermost assignment, the connector can set
`delivery_journal: true`. For private channels (`P`) only, the connector can
also bind the registered team using `mattermost_team_id` (26 lowercase ASCII
letters or digits). The connector checks the registration and current readers.
Both fields participate in the signature and are omitted when unset.

Only for a new ordinary group (`G`) with this marker, Orpheus sends top-level
`current_group: true` to Kord in `issue_assignment` after confirming the
current exact roster and verifying the fresh signature. Neither signed field
is copied into the provider projection. Renewals still check the audience
and omit `current_group`. Neither retention nor expiration rules change.

For a receipt, Orpheus checks the stored signature, actor, invocation, original
thread and signed request for this run without issuing or renewing credentials.
A receipt grants no access to data. A legacy ordinary assignment without the
marker cannot use this journal. Older HTTP handlers reject the new ordinary
claims. Do not retry a send on rejection.

### Continuous corporate runs

The connector sets `continuous_run: true` before sealing the ordinary assignment.
This covers Mark, DevKord and Counsel on Telegram and Mattermost, plus Finance
and CXAssist on Mattermost. The usual audience witness and fresh admission apply.
Mattermost group messages (`G`) require the exact, complete readers of a
signed continuous run or an ordinary signed delivery journal assignment.
A team witness does not authorize a group message.
The signed mode is separate from Mark's fixed window, private delegation,
parent reads, report stages and scheduled occurrences. They keep their contracts.

The worker can omit the execution deadline only when the stored request is
signed and every protected service returned `continuous_run: true`. Each
successful renewal preserves the original scope. The issuer confirms the same
active invocation and assignment digest with Core. It checks the short lease,
revocation and technical connection. It does not poll the room for a different
membership. The next request receives its own current access decision.

The worker publishes `continuous_run: true` in the matching `run.json` only
for this mode. This lets tools distinguish a rolling horizon at the start of
the run. Check the run and invocation IDs before reading the deadline. The
marker never grants access or authorizes retrying an external action.

The provider keeps a 300-second lease and a 1,200-second planning horizon,
measured from issue or the latest successful renewal. The worker saves the
renewed credential state before atomically updating `run.json`. A lost response
uses the original renewal key. Recovery resumes observation of the existing
turn. It never submits the prompt again. Terminal state, cancellation, revocation
and a missed renewal end access.

Token counters remain cumulative. Crossing the session token threshold keeps
the same turn and renewal loop active for a confirmed continuous assignment.
Other runs still stop at the threshold. A later assignment requires its own
decision. Sandbox limits, cancellation and service revocation remain effective.

### Recovering a model reply

An explicit rejection of `turn/start` allows the worker to retry just the
last input. It never injects the earlier messages twice. If the selected model
is unavailable, the worker can use a different model from the same workflow
with the same masking, gateway, account and credential source. It prefers a
matching effort and uses catalog order for ties. Without an eligible profile
the failure stands. This leaves the chat selection unchanged.

After a confirmed transient failure, stream disconnect or empty completion,
the worker can request the missing answer in the same thread. The original
run, access decision, readers and accounting stay in place. The worker records
a single continuation before dispatch. It observes an uncertain start by its
unique marker instead of retrying it. A second empty result ends recovery.
A lost first receipt must match a single new turn before recovery. The worker
checks for cancellation again immediately before requesting a continuation.
A recorded answer or tool call prevents replay. An unrecognized item marks
the original start receipt as unsafe to repeat, even if a shorter snapshot
omits that item after a reconnect. A blank placeholder with the same ID as
a completed journal item goes through normal journal recovery.

Late usage reports for the original turn still count toward the same run
while the continuation is pending or active. Both turns share the session's
cumulative counters. A repeated report adds no usage and cannot confirm a
pending start.

For Mattermost and Telegram file hooks, the sandbox reports only whether the
current run's outbox is empty. A nonempty or unreadable outbox blocks the
extra model call. The connector still owns file collection and delivery.
Counsel uses the same worker logic with gateway retries still disabled.

### Retaining an ordinary assignment

The registered connector may sign a new session or run with
`X-Orpheus-Assignment-Request`. Its MAC covers the POST path including the
session ID, idempotency key and complete request body before input masking.
Core verifies the originating connector and stores the mode with the admitted
run. A lease check verifies the signed author, destination, input and invocation
against that admission. A new message must enter through a new admission.

The provider can confirm an active assignment by sending its original
`assignment_digest` to the existing confirmation endpoint. Core echoes the digest
only for the matching active, unexpired, enrolled invocation. Explicit audience
and publication checks still use the full connector witness. Deploy the issuer
before Core and enable signing in the connector last.
