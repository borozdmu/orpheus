<p align="center">
  <a href="https://orpheus-agents.github.io/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/orpheus-logo.svg">
      <img src=".github/orpheus-logo-light.svg" alt="Orpheus" width="240">
    </picture>
  </a>
</p>

# Orpheus

The orchestrator of AI agents working in [AgentBox](https://agentbox.ru) sandboxes.
Implemented in Go 1.27 with PostgreSQL 16.

## Quick start

Requirements: Docker with Compose v2.24 or newer, and Make.

```sh
cp .env.dist .env
cp orpheus.toml.dist orpheus.toml
```

Set `AGENTBOX_API_KEY` and `OPENAI_API_KEY` in `.env`.
Add `model = "your-model"` under `[profiles.default]` in `orpheus.toml`.
The copied configuration already registers `orpheus-codex`. To allow another
AgentBox template, add its exact name to `orpheus.toml`, for example:

```toml
[templates."orpheus-codex:v1.2.0"]
description = "Pinned sandbox"
```

At least one template is required; each key is its exact AgentBox name, including any tag.

```sh
make start
curl -fsS http://localhost:9100/ready
```

The API is available at `http://localhost:8000`. By default, session requests require
`Authorization: Bearer <key>` using a key from `PUBLIC_API_KEYS` in `.env`.
For read-only browser access, see [browser authentication](docs/browser-auth.md).
For the dashboard snapshot and session filters, see [dashboard analytics](docs/dashboard-analytics.md).
For profile settings, template registration and catalog APIs, see
[profiles and templates](docs/profiles-and-templates.md).
For the experimental temporary service credentials provider, see
[service credentials](docs/service-credentials.md).
Provider requests allow up to one minute for a fresh access projection. Earlier
caller cancellation still ends the request; the timeout does not extend a
credential's lifetime or retry an uncertain issue operation.
For provider quota snapshots by account, see [account limits](docs/account-limits.md).
For database-backed Prometheus metrics on the internal system listener, see
[service metrics](docs/service-metrics.md).
Run `make stop` to stop the project; database data is preserved.

Service credential issue and renewal allow up to 60 seconds for the provider's
fresh access projection, bounded by the caller's earlier deadline. This does
not extend credential lifetimes or retry an uncertain issuance.
The worker also provides `run.json` beside each protected service's token, with
the current run ID and the provider-confirmed deadline. Tools can check
the remaining time before starting a mutation and reserve time for readback.
The metadata contains no token or access scope; cleanup removes it with the token.

Ordinary corporate assignments can request a [continuous run](docs/service-credentials.md#continuous-corporate-runs).
The connector signs the initial request. Every issuer must confirm the mode.
While that same run is active, the worker renews short leases and refreshes
`run.json`. Only these runs have `continuous_run: true` in that file. A renewal
never starts a new turn or adds a new reader. A verified continuous assignment
keeps running when its session token counter reaches the configured threshold.
See [model reply recovery](docs/service-credentials.md#recovering-a-model-reply)
for compatible model selection, interrupted replies and empty results.

[Assignment recovery](internal/worker/assignment_journal.go) uses the existing
session and operation records. Before launching a process, starting a turn or
sending a clarification, the worker locks the session and reads the operation
again. Only an unattempted pending operation can be dispatched. Confirmed
operations reuse their result. A missing acknowledgement requires reconciliation.
The internal record contains a version, conversation and request IDs, state and
next step. These identifiers do not grant access to messages or files. Each
connector must check access in the current conversation before recovering data.

Run and hook deadlines are independent of the sandbox timeout. The worker creates
and reconnects sandboxes with a five-minute lease and renews it once per minute
while preparing, executing or finalizing a run. A one-hour run does not require
requesting more than one hour from AgentBox to cover hooks and cleanup. If the
worker stops renewing, AgentBox auto-pauses the sandbox when the lease expires;
after a run, Orpheus deletes a single-run sandbox or pauses a reusable one.

If command/RPC observation fails after execution started, the worker can read
the known native journal through the independent file API (10 seconds, 32 MiB).
Only an explicitly completed turn matching the saved context and turn IDs is
reconciled. A missing/incomplete journal, refusal of access or a mismatched ID
keeps normal reconnection active. Recovery never resubmits model work or bypasses
service credentials and finalization hooks. Native command output is marked
incomplete when only its last chunk is available; existing complete results stay
intact. The worker logs `Completed turn recovered through file observation` with
session and run IDs, without message or tool contents.
If the harness exits after recording a result, the worker keeps that result
while the pending `after_run` hook finishes.
The AgentBox plan's maximum uninterrupted sandbox lifetime still applies:
lease renewal does not extend that limit.

Paused reusable sandboxes expire after 14 days by default. See
[sandbox retention](docs/sandbox-retention.md) for configuration, cleanup behavior
and the continuation API contract.

Initial sandbox creation and connection have a separate, persisted two-minute
provisioning deadline. Set `SANDBOX_PROVISION_TIMEOUT_SECONDS` to change it for new
attempts. Cancellation during this stage completes locally even if AgentBox is
unreachable; an expired attempt fails with `sandbox_provision_timeout`.

Orpheus never automatically repeats a Create with an unknown outcome. It searches
using the original operation metadata with persisted backoff. If pages overlap,
the worker counts each sandbox ID once. Different IDs for the same operation
remain a conflict. A cancelled or
expired attempt cannot start agent work: a late sandbox is deleted directly,
including for reusable sessions. The session remains unavailable, with its
capacity slot reserved until deletion is confirmed. An empty search is not proof
of absence, so an unresolved resource can retain a slot indefinitely. Existing
run results remain readable; `sandbox.error` reports pending cleanup or conflicts.

On upgrade, old cancelling creations complete as cancelled and expired creations
fail on the first local pass. After acquiring execution ownership, the worker
restores unresolved reservations once more to cover writes made by the old worker
during rollout. Legacy adopted environments keep their normal lifecycle. Do not
roll back just the worker binary after new cleanup obligations have been recorded;
migration Down is not a production rollback procedure.

## Go API client

Connectors import `github.com/orpheus-agents/orpheus/client`. The public HTTP client
and wire types are generated from `api/openapi.yaml` with the pinned `oapi-codegen`
version. No server startup, database connection or connector-side generation is needed.

The client belongs to the root Go module and uses the same `vX.Y.Z` release tag as
Orpheus. Pin a tag containing the client with
`go get github.com/orpheus-agents/orpheus/client@<release-tag>`; `v0.1.0` predates it.
See [client usage](client/README.md) for authentication, responses and SSE.

Regular CI runs `make check`, including client generation, tests and compilation.
Tag pushes run only `make build-client` before publishing the image; generation
checks and tests are not repeated on tags.
Go consumers obtain the source from the Git tag: a separate binary or package
registry upload is unnecessary. Generation happens before committing; CI rejects
stale output instead of silently generating a different release.
[Go module publishing](https://go.dev/doc/modules/publishing).

## One-time decisions

Corporate Telegram and Mattermost receivers use signed POSTs to
`/api/v1/agent-access/requests` and `/api/v1/agent-access/requests/reply`.
The original connector authenticates the platform user and signs the original
assignment, author, delivery route, question and choice. A reply without the exact question ID
cannot confirm a request. Only the first verified decision is recorded.

The worker requires a matching Provider decision and a safe description before
showing an action. It checks both again before accepting the answer. A generic
run grant, an unrecognized command or an unknown file operation cannot grant
execution. An unavailable issuer leaves the operation denied. The issuer must
already support this specific operation. A receiver must verify the sender and route of each
text reply against a confirmed prompt before submitting a choice.

The existing operations journal binds consumption to the current session, run,
native turn and operation. Cancellation, a different turn, a different grant
or an uncertain send cannot transfer consent to another operation. No database
migration is required.

For operator-approved MCP writes, Provider can include a single typed target
such as `edit_order:651` in the existing confirmation. The receiver displays
the corresponding action and object number. Field contents never enter this
description. If no single target is known, the original source, tool and
operation reference remain visible. Poll and consume must match the initial
description as well as the full operation and assignment.

## Mattermost delivery attempts

An accepted corporate run and a posted answer have different outcomes.
The owning connector signs each POST to
`/api/v1/sessions/{sid}/runs/{rid}/deliveries` with the original connector key.
It must claim each immutable part before creating a post. Only the transaction
returning `send: true` may create it. A repeated claim, including a replay
after a restart, cannot grant a second send. A verified native receipt settles
the same attempt even after the execution credential expires.

Read `deliveries` on the run for the latest result per part. Treat both
`sending` and `uncertain` as unconfirmed. Keep later parts pending until a receipt
matches. Only a proven rate limit or a failed check before sending allows
a fresh claim. An independent part has its own identity. The session operation
journal records technical IDs, part positions and fixed status codes. Never
submit post text, file contents, credentials or remote error details.

For signed continuous corporate Mattermost runs, record a confirmed loss of audience
access as `audience_revoked`. It closes the rest of that answer, including
unsent parts, across restarts. A new question has its own delivery history.
If a temporary check fails after a claim but before any outgoing write,
only the current sender can record `send_not_started`. A new attempt still
requires a fresh audience check. Never use this action for an uncertain send.
Upgrade the journal before the receiver. Keep a compatible journal while
these records exist, since an older core can treat a revocation as retryable.

For a protected Counsel reply, build Core and the receiver with the same
[verified Mattermost origin](agentcontract/counsel_reply_instance.txt).
Only this exact origin uses the registered author namespace `mattermost:counsel`.
All other installations retain the workflow namespace. Before changing the
origin, verify the receiver registration, source, dedicated signing key and
Provider binding, then rebuild both components. The origin alone grants no
access. Session keys and invocation IDs still use the workflow name.

## Release compatibility

The [schedule admission guide](docs/schedule-consumer-readiness.md) describes
how to bind an agent to a receiver and a workspace without pinning a chat.
Each protected occurrence requires a separate schedule signature and its
own confirmed destination. Public sessions do not gain scheduling rights.

After merging into `main`, wait for this project's exact SHA to appear in the
[latest verified manifest](https://github.com/borozdmu/ai-agents-releases-ci/blob/latest-verified/latest.json)
before releasing. If it is absent, inspect the
[`cross-repository.yml` run history](https://github.com/borozdmu/ai-agents-releases-ci/actions/workflows/cross-repository.yml)
for pending product CI or cross-repository failures. To run it manually, select
**Run workflow** on `main` with `latest: true`; add `force: true` to retry after a
failure. A previous success does not verify a new SHA. This checks compatibility
and installs nothing on the server; installation is a separate step requiring
separate approval.

For shared API restarts, follow the [admission hold procedure](docs/shared-admission.md).
It requires an operator-owned tenant mount and a separate first-install plan.

### Check schedule history before rollback

Run the candidate binary in the service's existing environment. For a worker,
use `orpheus check-schedule-rollback`. For `serve-shared`, pass the same tenant
directory, for example `orpheus check-schedule-rollback /tenants`. The latter
checks every tenant database, including tenants without schedule configuration.

Require exit code 0, exactly `safe\n` on stdout and empty stderr. Keep the
compatible binary on `review\n` (exit 1), timeout or any other result.
The command reads each database in a read-only repeatable-read transaction.
It checks historical assignments against their sealed grants and original
signatures locally. An ordinary assignment can pass even after expiry.
A protected admission blocks rollback even when it has no scheduled text.
Missing proof of origin, inconsistent history, unfinished revocation or cleanup,
an unavailable database or an unreadable schema also require review.

Keep admissions closed throughout the check and compare the database routes
and work snapshots again before replacing the program. The command neither
locks out other writers nor changes the schema, credentials or running services.

## Service access

A single `GET /api/v1/sessions/{sid}/runs/{rid}` reports `service_active`
from the same read-only snapshot as the run. Cancellation stops new service
work even while the worker still occupies the session. Long tasks remain
eligible until cancellation or completion. Services require an explicit true
value and independently authorize each requested resource.

For memory access, send both `session_id` and `run_id` with `invocation_id`
to the authenticated `POST /api/v1/agent-access/confirm`. The server matches
the active run before and after the audience check. Require the exact identifiers
in the response. A missing or mismatched identifier cannot confirm access.
This uses existing credential records and requires no schema changes.

Define named groups of worker ENV names in `orpheus.toml`:

```toml
[services.helpdesk]
name = "Helpdesk"
description = "Read tickets and publish replies."
env_from = ["HELPDESK_URL", "HELPDESK_TOKEN"]
```

Supply values to the worker. `GET /api/v1/services` returns the catalog without
secret values. A trusted service entry may also define `before_run` as a script
with a shebang. Selected session services append their scripts after the caller's
`before_run`, in service-code order. Each script keeps its own interpreter and
runs as a separate program in the same sandbox; the first failure stops the
hook. Scripts inherit the hook environment and initial working directory, not
process-local exports or directory changes from preceding scripts. The combined
script is frozen with the session and has the existing 65536-byte limit. An
unselected service never installs anything. The public service catalog and SDK
do not accept or expose a service script field. A service with `before_run` must
be selected in `configuration.sandbox.services`; selecting it only for one run
returns `422 invalid_service_scope`. Existing accepted session hooks and
idempotent replays remain frozen when the catalog changes. Selected scripts are
visible through the existing session hooks: use public installer code, never
credentials or secrets.

Select codes in `configuration.sandbox.services` for the agent
and session hooks, or top-level `services` for only that run's `before_run` and
`after_run`. Services combine with `env_from`. Their ENV names also join the
explicit `HARNESS_ENV_ALLOWLIST` on API and worker. No service is automatically
selected. Unknown codes reject the request with `422 unknown_service`.

Accepted sessions and runs retain service snapshots. Catalog edits apply to new
sessions and runs, not existing snapshots. See the [service setup guide](https://orpheus-agents.github.io/en/configuration/secrets.html).

## Refresh file scripts on the next run

Telegram and Mattermost can upgrade the file installer and exporter together
in an existing conversation. The default allows no replacements. For each
approved direction, pin the exact UTF-8 bytes of the two released connector
programs in `orpheus.toml`. Use lowercase SHA-256 hex strings, including the
programs' final line endings in the hashed bytes. Exclude service installers.

```toml
[[file_script_updates]]
connector = "telegram"
previous_before_run_sha256 = "<current installer hash>"
previous_after_run_sha256  = "<current exporter hash>"
before_run_sha256          = "<approved installer hash>"
after_run_sha256           = "<approved exporter hash>"
```

Use `connector = "mattermost"` for Mattermost. To roll back, authorize the
reverse transition and send the previous pair with the next run.

1. Read the session or its list entry. Compare `file_script_before_run_sha256`
   and the digest of `configuration.hooks.after_run` with the connector release.
   Omit `file_scripts` when both match. If an upgrade is needed, require
   `file_script_refresh: true` and a recognized predecessor.
2. Prepare the normal `POST /api/v1/sessions/{sid}/runs`. Set
   `file_scripts.expected_before_run_sha256` and `expected_after_run_sha256`
   to hashes of the complete current hook strings from the session, including
   any service wrapper. Send the two new connector scripts as
   `file_scripts.before_run` and `file_scripts.after_run`. Sign the complete
   request as usual for signed assignments.
3. For Mattermost, reserve the submission as described below before sending
   the run. Telegram can recover a lost response using the original request
   body and idempotency key. A busy session or stale pair returns 409. An
   unapproved pair or mismatched corporate source returns 403. Keep the
   existing session.

Admission commits both scripts with the run. The worker uses the existing hook
journal and sandbox. A file-only update keeps the frozen service installers.
The hook timeout, history, owner and access checks stay in place.

### Refresh skills in an existing sandbox

Use the same file-script transition for Telegram and Mattermost. Only use
public skill files intended for every session with the specified binding.
Keep credentials and private data out of the manifest. Roll out the API and
worker together before enabling a marked connector pair.

1. Prepare the exact UTF-8 manifest string. Each path is relative to
   `~/.agents/skills`. Pin the previous file's SHA-256 or use an empty
   string for a new file. Use the same manifest for compatible transports.
2. Insert `# orpheus-skills-sha256=<lowercase SHA-256 of the manifest>`
   as the second line of both scripts, ending the line with LF. Pin the
   resulting connector hashes in the regular `file_script_updates` rule.
3. Configure each allowed binding on both the API and worker. Use the
   physical template of the existing session. A new template needs its own
   binding. The example below adds a file.

```toml
[[skill_bundles]]
namespace = "telegram/example"
profile = "default"
template = "codex"
before_run_sha256 = "<marked connector installer hash>"
after_run_sha256 = "<marked connector exporter hash>"
manifest = '{"files":[{"path":"report/SKILL.md","previous_sha256":"","content":"---\nname: report\ndescription: Report\n---\nReport instructions\n"}]}'
```

For a simultaneous change of a selected service installer, pin both
`previous_combined_before_run_sha256` and `combined_before_run_sha256`
in the same bundle. These cover the full previous and proposed wrappers,
including the selected service programs in order. Omitting both preserves
the previous service programs. The transition never selects a service.
To update both original and rolled-back sessions, allow each exact prior
wrapper in a separate binding. Both bindings must name the same target
wrapper and manifest. Also authorize each source pair in `file_script_updates`.

After the previous run finishes, admission checks the route and access scope
as usual. The hook runner checks the manifest and all predecessors before
replacing individual files. It accepts files already at the target, so the
next preparation can finish an interrupted installation. A conflict stops
preparation before model input. The worker refreshes the Codex skill catalog
in the existing workspace before the next turn. Every updated `SKILL.md`
must appear at its exact path as an enabled skill. Supporting files do
not require separate catalog entries. No session or database migration
is required.

For rollback, keep both bundles available and authorize a distinct marked
return pair with the previous content and the new files' digests. Added
files remain in place. Removing the marker cannot restore file contents.
Keep a compatible worker while any session uses a marked pair.

### Recover a Mattermost refusal

A protected Mattermost follow-up can select a model that the existing session
cannot use. Core records a final `incompatible_model_profile` refusal in the
operations journal before returning HTTP 422. It creates no run and leaves
the session's file scripts unchanged.

Read `model_refusals` in the session history after a restart. Match the request
key, thread and exact trigger versions. Use the revision and input hash to
reconcile the original notice. The receipt contains no text or attachments.
A later independent question can start normally. A file script reservation
still protects its original input. Never infer a refusal from a timeout.

For a signed skill update, include `refusal_input` in the claim. Send only the
request key, anchor, workflow revision, input digest and ordered post versions.
Only Core sets `reason`. A final refusal before reservation records
`file_script_attempt_conflict`. If the sandbox disappears after reservation,
Core commits `session_unavailable` and the failed attempt together. A failed
commit must not acknowledge either outcome.

Match the session, request key, anchor and complete ordered trigger list.
A confirmed sandbox loss lets a signed edit enter a replacement session under
the usual access checks. An unchanged version or an unresolved attempt stays
blocked. Retain a journal-aware receiver and Core when rolling back with
outstanding refusals.

For a signed ordinary Mattermost follow-up without `file_scripts`, Core can
record a definitive `session_unavailable` in `session_refusals` on the old
session. Deploy Core first. After a restart, check accepted history first.
Only use one unconsumed receipt for the latest completed predecessor in the
same thread. Recheck the author, readers, permissions, files and post versions.
Reconstruct the exact assignment at its original observation time and verify
its digest. Never resume from a missing, ambiguous or expired receipt.

Send the signed `CreateSession` with `session_refusal.session_id` and
`session_refusal.request_key` identifying the refused run request. Core
checks current grants and consumes the receipt in the same transaction as
the first replacement run. A failed transaction leaves it unconsumed.
After a lost response, reconcile the original replacement key. A different
key, invocation or batch cannot reopen a refused post. A new question uses
ordinary admission. Keep both components receipt-aware during rollback
while any affected input is unresolved.

### Reserve a Mattermost file script submission

Deploy Core before the receiver. On restart, read all sessions for the
workflow and thread, including deleted environments. Match accepted inputs
in history first. Check each session's `file_script_attempts` for overlapping
trigger posts before choosing a run or a replacement session. An empty array
means the journal is available. If the field is missing, do not attempt a
script change or recover an unknown submission on that server.

For a new Mattermost `CreateRun` with `file_scripts`, finish preparing the
request and call `POST /api/v1/sessions/{sid}/file-script-attempts` with the
same `Idempotency-Key`. Send the original `anchor`, the ordered
`trigger_post_ids` and `request_sha256` of the exact JSON bytes about to go
on the wire. The Go client exposes `ClaimFileScriptAttempt`. For corporate
sessions, sign the reservation with `agentcontract.SignFileScriptAttemptRequest`
using the owning connector's key. Keep the run's usual signature and access
checks. Reserving an input never issues credentials or changes hooks.

Only the caller receiving `submit: true` may send the prepared request once.
A lost response, a repeated claim, a changed batch containing a reserved post,
or a different session for the same thread grants no new submission.
The existing PostgreSQL operations journal records these states.

| State | Meaning |
|---|---|
| `pending` | Reserved. The original request may still arrive. |
| `sending` | Core received the matching request. Its outcome is unknown. |
| `failed` | Core recorded an explicit admission refusal. |
| `confirmed` | The run, its input, both scripts and the receipt committed together. |

After a restart, `GetSession` and `ListSessions` include
`reason: "service_scope_changed"` only on a `failed` attempt for which Core
recorded that exact HTTP 409 refusal. Match the receipt to the original
session, request key and trigger posts. Earlier receipts and other
refusals omit the reason. Never infer a scope change from `failed` alone.
The reason can guide the next independent input. It never authorizes
another submission of the reserved posts.

Use the original session's history to recover a confirmed run. Keep an
unresolved input for reconciliation across restarts. Never resubmit it or
move it to another workspace. Independent posts remain eligible. Before
rolling back either component, reconcile outstanding attempts and verify
that the receiver can still read the journal. Keep the recorded operations.

## Development

В отображаемой истории нулевой символ U+0000 заменяется на U+FFFD, поскольку
PostgreSQL не принимает U+0000 в `text` и `jsonb`. Это относится к сообщениям,
ошибкам и JSON входов и результатов инструментов. При совпадении ключей после
замены объект отображается JSON-строкой с сохранением обоих значений. Команды
и данные нативного агента не изменяются; такой вывод не блокирует сохранение
и завершение запуска.

The application, generators, linters and tests run in Docker; host Go and Python
are not required.

On Linux, Make uses the host UID/GID for development containers. Override with
`ORPHEUS_UID=1000 ORPHEUS_GID=1000 make <target>` when needed; other hosts default
to `1000:1000`.

The `migrate` command reads `migrations/` relative to the container's working
directory. Use `migrate --dir /path/to/migrations up` or
`ORPHEUS_MIGRATIONS_DIR` to select another directory inside the container.

| Command | Purpose |
| --- | --- |
| `make tools` / `make tools-build` | Ensure the matching tools image exists / explicitly rebuild it |
| `make start` / `make stop` | Start or stop Compose services; preserve database volumes |
| `make migrate` | Apply Goose migrations from `migrations/` |
| `make generate` | Generate OpenAPI server, public Go client and sqlc queries/models |
| `make generate-check` | Compare all generated content, including missing/obsolete files, without changing the checkout |
| `make generate-client` / `make generate-client-check` | Generate / check only the Go client; no SQL generation |
| `make test-client` / `make build-client` | Test the client with the race detector / compile the package |
| `make sqlc-check` | Prepare all SQL queries against an isolated PostgreSQL schema created by Goose |
| `make fix` / `make gofix` | Format Go / apply Go toolchain fixes |
| `make tidy-check` | Check `go.mod` and `go.sum` with `go mod tidy -diff`, without modifying files |
| `make deadcode` | Reject unreachable Go functions, including test entrypoints and integration/live build tags |
| `make lint` | Go, OpenAPI, Dockerfile and Python reader checks |
| `make test` | Unit, reader, PostgreSQL, S3 and migration tests |
| `make test-go-race` | Unit and integration tests with the race detector |
| `make test-saml` | Signed SAML round trip through the production HTTP handler and isolated Keycloak; no UI required |
| `make test-live` | Run real AgentBox/Codex, lost-response recovery, reconnect and account-file checks; CI runs these when both API-key secrets are configured |
| `make vuln` | govulncheck policy and Trivy scans; see [security checks](docs/security-checks.md) for the temporary reviewed SAML exception |
| `make vuln-raw` | Run govulncheck without the reviewed false-positive policy |
| `make build` | Compile the application inside the tools container |
| `make docker-build` / `make smoke` | Build images / verify production serve, worker, migrate and shutdown |
| `make check` | Check generation, module tidiness, Go fixes, lint, dead code, SQL, tests, race, vulnerabilities and compilation |

For the transport-independent corporate assignment, repeated current-audience
checks and durable token revocation, see [corporate agent access](docs/corporate-agents.md).
For a long-running report, the connector can bind each stage to one authenticated
task and reuse its original grant. See [continuing a protected report](docs/service-credentials.md#continuing-a-protected-report).

Private Skillum workers use a role-specific HTTPS Work issuer configured with
`ORPHEUS_WORK_ISSUER_URL` and `ORPHEUS_WORK_ISSUER_TOKEN`. Provision these
workers without the shared AgentBox project key. The SDK sends the verified
session owner and role credential to the issuer on every control-plane request.
Work checks its sandbox registry before it uses the project credential.

### Chat model catalog

The shared `/model` selector lists the workflow's provisioned profiles. A GPT
version floor applies to display only. Other model families remain visible.
An explicit model and effort must match a profile in the same workflow.
