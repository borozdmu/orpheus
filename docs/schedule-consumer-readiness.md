# Private schedule consumer readiness

Version 2 of the schedule anchor binds the workspace, instance, generation,
agent, connector, source, policy server and signing key. Omit
`policy_channel_id` and `policy_channel_type` from the anchor and readiness
route. The connector signs the actual destination and full audience on
each new run. Core checks that assignment and Kord Provider authorizes
the readers. Omitting either field in a version 1 anchor remains invalid.

Use the `<workspace UUID>/<connector>/<source>` key under `schedule_witnesses`
to select a distinct confirmation key for each Telegram and Mattermost
receiver. An existing bare workspace key is Telegram-only. The same
source cannot have both forms.

`serve-shared` accepts `POST /internal/v1/schedule-consumer/readiness` only on a dedicated Linux activated Unix stream listener. Without an operator installation file, nothing changes. The launcher must call `listen` as the non-root identity pinned by the client; the socket path is root-owned, mode 0660. Neither public HTTP nor the existing mTLS authority serves this protocol.

Set `ORPHEUS_SHARED_SCHEDULE_CONSUMER_ROOT` and provision `<root>/<tenant>/installation.json` under `ORPHEUS_SHARED_SCHEDULE_CONFIG_GID`, with the same protection as the schedule anchor. Pin `tenant_id`, UUIDv4 `installation_id`, `socket_path`, `socket_gid` (decimal string), `socket_fd_name` (`schedule-consumer-…`), and non-root `caller_uid` and `caller_gid` (numbers). Provision distinct 32-byte binary keys in `request_key_file` and `response_key_file`. Use a separate listener and key pair for each tenant. A bad installation does not disable public routes or run authority.

`binding` and `database` hold the exact wire binding and policy writer database stamp. Obtain them independently from the installation operator; they are not learned from requests or Core PostgreSQL. `route` pins `connector`, `source`, `policy_instance`, `policy_channel_type`, `policy_channel_id`, and `schedule_key_id` in admission; `service` pins the schedule admission service. Core checks that route in its live admission verifier and checks the same tenant run authority.

A challenge has schema `schedule-consumer-installation.v2`, service `core`, `requestId`, `parentNonce`, `nonce`, `binding`, `database`, and `connector`. MAC headers are `X-Schedule-Installation-Request-MAC` and `X-Schedule-Installation-Response-MAC`: lowercase HMAC-SHA256 hex over the UTF-8 domain (`kord.schedule.installation.request.v2\n` or `kord.schedule.installation.response.v2\n`) followed by the exact body. A successful response repeats the validated challenge, adds `installationId`, `buildSha256` of the executing binary, `features: ["schedule-assignment.v2"]`, and `observedAt`/`expiresAt` in Unix milliseconds. Refusal produces no signed observation. An observation does not create a run, grant credentials, or certify an external service.

Wire `binding`: `workspaceId`, `instanceId`, `generationId`, `bindingId`, `agentKeySha256`, `resourceKey`, `deploymentId`, `operatorBindingId`, `policyAgent`. Wire `database`: `lineageId`, `restoreEpoch`, `fenceEpoch`, `systemId`, `databaseOid`, `timelineId` (integer), `postmasterStarted`. The nonce fields are 64 lowercase hex characters; `requestId` is a canonical UUIDv4. Success includes a five-second expiry. Requests and responses use bounded JSON bodies and strict field sets.

The protected file also pins `profile` (exact enrolled profile name) and `interactive_client` (`code` and lowercase hex `sha256`). Compute the fingerprint from the installed catalog definition: start SHA-256 with the bytes `orpheus.schedule-interactive-client.v1\n` (a final newline). Append the UTF-8 service code, the exact TOML-decoded `before_run` contents, and each unique `env_from` name in lexical order. Frame every field as ASCII decimal byte length, colon, then the field bytes. Do not include environment values. This checks an independently selected interactive service alongside the signed issuer through normal service resolution; it does not add that service to a planned run.

The observation uses the admission routes actually registered on the tenant API, and the same tenant store and verifier. It checks the original operating authority accept loop, the protected path and actual Unix socket identity and shutdown state, and revalidates the protected CA, key and certificate material against what the running server loaded. The local read-only authority query uses the same Core store without an invocation. No probe sends HTTP or TLS traffic to those handlers. Neither external connectivity nor an actual invocation or rights change is certified.
