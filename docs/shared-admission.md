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

## Procedure

Use the trusted Docker host. Hold the deployment lock across the entire
procedure. Verify the running image, bind mount and direct container address.
Set `ROOT` to the canonical host directory mounted as the tenant root and
`IP` to the individual container IP. Do not use a load balancer.

1. Save a private configuration backup. Verify every tenant's database and
   candidate catalogs in isolation. Record the healthy baseline, queue and
   delivery state. Pause ingress where required for reliable retries.
2. Run `python3 tools/shared-admission.py status --address "$IP"`. Require
   `open` and record its instance as `OLD`. Generate and record a new ID with
   `HOLD=$(python3 -c 'import uuid; print(uuid.uuid4())')`.
3. Install the hold once. The helper uses an exclusive directory lock for
   each update, refuses to replace an existing hold and flushes it to disk.

   ```sh
   python3 tools/shared-admission.py hold --root "$ROOT" --address "$IP" --instance "$OLD" --hold-id "$HOLD"
   ```

   If a write is still running, the helper exits unsuccessfully and leaves
   the hold in place. Inspect status and use the read-only check below until
   it succeeds. Keep the result with the deployment record.

   ```sh
   python3 tools/shared-admission.py check --root "$ROOT" --address "$IP" --instance "$OLD" --hold-id "$HOLD"
   ```

4. Require `drained`, zero active writes and both expected IDs. Check all
   worker queues, accepted and running jobs, deliveries and unresolved grants
   separately. A drained HTTP handler may already have queued a job. If work
   needs a blocked callback, abort the switch and release the original hold
   under the old instance after checking that its configuration is unchanged.
5. Immediately before the authorized restart repeat the check. Preserve the
   mount and marker through restart. Discover the replacement IP, verify its
   identity, read status and record a different instance as `NEW`. Repeat
   `check` with that IP and `NEW`, keeping the same `HOLD`. Compare every
   tenant's profiles, templates and services to the approved plan. Check
   worker health and the actual connector configuration before releasing.
6. Only after acceptance, release the matching hold and verify `open`.

   ```sh
   python3 tools/shared-admission.py release --root "$ROOT" --address "$IP" --instance "$NEW" --hold-id "$HOLD"
   ```

   Resume paused clients and check acceptance, delivery and duplicates.

## Recovery

Never auto-release on timeout. If an operator command loses its response,
inspect the marker and status before deciding what remains. A changed instance
before the first drained observation invalidates the procedure. Reconcile
pending operations by their original identifiers. After a failed switch,
restore the approved snapshot under the same hold, verify the restored
process and every tenant, then release using its actual instance. An older
binary without this mechanism requires independent protection before rollback.
