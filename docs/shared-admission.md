# Hold shared API writes during maintenance

Use this procedure for a single verified `serve-shared` instance. Work, Space,
chat connectors and schedulers must all submit runs through that instance.
Inventory alternate routes, other API processes and independent writers first.
Stop if any path bypasses this gate or if a client cannot handle a temporary
refusal safely. Keep the system port on the trusted operator network.

## First installation

An older process ignores the hold file. Its readiness and an empty run queue
cannot establish that credential issuance has finished. For the first upgrade,
require an independently verified upstream pause covering all entry points,
completion of in-flight operations and an approved maintenance window. Keep
that protection through rollback. Never restart an unprotected instance on
the strength of a receipt from a different process.

## Contract

The host owns the tenant directory and mounts it read-only at the same path
inside every replacement. Only the release operator may write its root.
Use a local filesystem with coherent directory lookups and atomic hard links.
The operator publishes a single file named `.admission-hold` containing a
fresh canonical UUID without a newline. It contains no credentials.
There is no network operation to set or remove a hold.

The API checks the file after bearer routing and before entering a tenant
handler. The marker check and writer count share a lock with the status probe.
While held, methods other than GET and HEAD return HTTP 503 with
`admission_paused` and `Retry-After: 5`. This includes cancellation and delivery
writes. Let existing jobs and deliveries finish before the hold whenever
possible. Clients retain the same idempotency key and input. Reconcile any
earlier uncertain outcome before retrying. Reads, streams and process health
probes continue. Streams can disconnect during restart.

`GET /admission` on port 9100 returns a fresh process `instance` UUID, a
`state`, the count of `active_writes` and, for valid holds, the `hold_id`.
A valid marker survives process replacement. A malformed, inaccessible or
writable-by-others marker blocks writes and returns 503 with state `invalid`.
Treat missing probes, timeouts and mismatched IDs as unknown outcomes.

## Switch one shared API

Use the trusted Docker host. Back up the configuration, verify each candidate
catalog and database in isolation and record the queue and delivery state.
Pause clients where needed for reliable retries. Keep these clients paused
until the original or replacement API confirms that writes are open.

Use the canonical host directory mounted read-only as the tenant root and
the direct container IP. Verify both against the running container. Read
`OLD` from the `instance` in the status response. Pick an unused receipt
path in the private operation directory outside the tenant root.

```sh
python3 tools/shared-admission.py status --address "$IP"

python3 tools/shared-admission.py run \
  --root "$ROOT" --address "$IP" --instance "$OLD" \
  --receipt "$RECEIPT" --verify "$VERIFY" --target "$TARGET" \
  -- "$SWITCH" [arguments...]
```

`VERIFY` and `SWITCH` are absolute paths to the release's trusted read-only
check and foreground switch command. Supply the approved target snapshot
digest as `TARGET`. Prepare both checks and the target before starting.
The switch command must preserve the mount and marker through restart.
It must finish its work before exiting and must leave the hold to the tool.
Do not start a second release operator inside this command.

`run` takes the same exclusive `/run/lock/orpheus-shared-core-handoff.lock`
as core-rollout before checking the baseline. It holds the lock through
the final probe. Children inherit the lock. A competing operation stops
before touching the marker. The CLI has no separate hold or release action.

1. Save the original process, address, version and catalog proof, tenant file
   hashes and permissions, verifier hash, target and new hold ID in the
   receipt. Publish the hold once. Require the exact process and hold ID,
   `drained` and zero active writes.
2. Repeat the release checks under the hold. Check the marker and process
   again. Persist `switching` **before** starting the command, including
   its first possible file edit.
3. After successful exit require a verified replacement on a different
   instance with the approved snapshot. Check the same hold and zero writes
   at its actual IP. Record the proof before removing the marker. Confirm
   `open` on that instance and save the result.

Before the switch, a failed check, a lost hold reply or SIGINT, SIGTERM or
SIGHUP triggers a fresh check of the original state. Only the matching
original process, catalogs, tenant files, own hold and zero writes allow
release. A cancelled operation exits unsuccessfully even when it restores
writes. After the switch starts, any uncertainty requires recovery.
There is no timer or background process that removes the hold.

## Release check contract

The tool invokes `"$VERIFY" PHASE ROOT HOLD_ID` without a shell. The check
must inspect the actual container, mount, direct endpoint and live catalogs
for every tenant. Fail on missing evidence. Exit zero only after all required
checks pass and print one JSON object with these fields.

| Field | Value |
| --- | --- |
| `phase`, `hold_id` | Exact phase and operation UUID supplied to the check |
| `address`, `instance` | Direct IP and canonical process UUID observed at that IP |
| `snapshot` | Lowercase SHA-256 of the release's stable version and catalog inventory |

Use the same deterministic inventory for the approved target, observed
versions and return. Include the actual image and binary, approved settings,
profiles, services and templates for each tenant. Exclude changing process
IDs, addresses and queue counts. Never put credentials or raw settings in
the output. The tool separately fingerprints every tenant's `settings.json`
and `orpheus.toml`, including owner, group and mode.

| Phase | Required evidence |
| --- | --- |
| `before` | Healthy original, expected mount, backups, candidate and original inventory checked |
| `ready` | Same original under the hold. Check worker queues, accepted and running jobs, deliveries and unresolved grants before the first change |
| `unchanged` | Original still intact, no partial change. A job waiting for a blocked callback can resume once writes reopen |
| `applied` | Approved new version, all catalogs, workers and connector settings verified |
| `restored` | Approved original version and all catalogs restored, workers and connectors verified |

A drained HTTP handler may already have queued a job. Fail `ready` if that
job prevents a safe switch. Keep all release checks read-only. The tool
probes the process and matches the hold itself.

## Recovery

Keep the original receipt and verifier. Check the recorded phase, actual
marker and direct endpoint. For a held API use the read-only command below
with its current instance and the receipt's hold ID.

```sh
python3 tools/shared-admission.py check --root "$ROOT" --address "$CURRENT_IP" \
  --instance "$CURRENT_INSTANCE" --hold-id "$HOLD"
python3 tools/shared-admission.py recover --receipt "$RECEIPT" \
  --verify "$VERIFY" --result "$RESULT"
```

| Receipt phase | How to select `RESULT` |
| --- | --- |
| `prepared` | Use `unchanged` after confirming the original process and no partial changes. This covers a hard kill before the switch |
| `switching` | Inspect the actual outcome. Use `applied` for the verified target or `restored` after a verified return to the original snapshot under the same hold |
| `releasing` | Use the recorded `outcome`. The current proof must match. If the marker is gone the tool only checks for `open` |
| `open` | The tool already confirmed open writes. No recovery command is needed |

`recover` takes the same operation lock and repeats the indicated checks.
It never runs the switch or rollback. For an interrupted change, perform
any required return under the deployment lock while preserving the original
hold. An older binary without this mechanism needs independent protection
before rollback. If the process, catalogs, hold or active writes cannot be
verified, keep the receipt and reconcile the discrepancy. Never delete
the marker manually or retry the switch on an unknown result.

Resume paused clients after confirmation. Reconcile pending work by its
original identifiers and check acceptance, delivery and duplicates.

The two-API core-rollout operator retains its own lock, receipts and checks
for both processes. It calls the Python functions `observe`, `check` and
`change` directly. Its pinned tool digest must match the approved file.
