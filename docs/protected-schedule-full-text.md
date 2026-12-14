# Protected schedule full text

Use this opt-in only for an operator-enrolled scheduler and its owning Telegram
witness. Legacy HTTP requests and assignments retain their existing caps. A
public API key, claimed workspace or a marker alone never enables larger reads.

## Exact bytes

The owning witness signs full rendered text in `Assignment.Text`. The mandatory
`Assignment.schedule_text` marker contains schema `schedule-full-text.v1`, exact
`workspace_id`, `schedule_id`, `occurrence_id`, `prefix_bytes`, and `brief_sha256`.
The independently verified source supplies a bounded UTF-8 generated prefix
(at most 16 KiB) and the literal valid Space brief (at most 1 MiB decoded UTF-8).
The boundary is in bytes on a UTF-8 character boundary. Both parts are preserved,
not trimmed, escaped as content, normalized or truncated. NUL is rejected. Core
requires one message containing exactly the same full rendered text. The
protected 16 MiB encoded envelope covers the two worst-case sixfold JSON
encodings of the bounded rendered text with room for bounded admission metadata.

The root-approved #39 purpose signer assembles the exact final body. Use the
`agentcontract.SignLargeScheduleRequest` helper: normal schedule HMAC frame over
path, canonical request key and raw SHA-256, with additional headers
`X-Orpheus-Schedule-Body-Key-ID` and `X-Orpheus-Schedule-Body-SHA256`. Core verifies
the configured per-key `allow_full_text` and declared digest, origin/path and
HMAC **before** an enlarged read. It checks declared length and exact SHA-256
again against actual bytes, then checks the signed assignment and operator tuple
normally. A valid header response cannot authorize altered bytes. Admitted stored
proof includes the distinct full-text flag and is rechecked on later authority.

Each authorized attempt adds `X-Orpheus-Schedule-Body-Issued-At` (canonical Unix
seconds no more than ten seconds old), fresh 32-byte lowercase hex
`X-Orpheus-Schedule-Body-Nonce`, and lowercase
`X-Orpheus-Schedule-Body-MAC`. The dedicated frame is
`orpheus.schedule.full-text.prebody.v1` + NUL + compact JSON string array of
`[method,path,key-id,idempotency-uuid,body-sha256,content-length,issued-at,nonce]`.
The exact measured length is authenticated before reads. Old scheme MAC alone
never widens a request. Each approved retry signs a fresh nonce and timestamp
while preserving the idempotency key and exact bytes. Core reserves nonces only
after both MACs pass, rejects reuse, limits concurrent enlarged reads and bounds
Core body work within the existing 30-second request read budget. These replay
checks are local to the serving process; never share the purpose credential
across simultaneous unfenced writers.

## Scoped witness transport

Bind a distinct 32-byte root-provisioned binary key to each exact workspace and
owning Telegram source. Configure Core's `schedule_witnesses` under the protected
credentials provider: map workspace UUID to `key_id`, `source`, `key_file` and
`key_gid`; retain the existing explicit `telegram/<source>` audience connector
and bearer. Key bytes are not sent or stored in run Config. The authenticated
connector is responsible for current operator enrollment, exact scheduled
source/prefix/brief, native actor and live roster; old interactive callbacks
are not a fallback for marked requests.

Only `/internal/audience/confirm` opts in through
`agentcontract.ConnectorHandlerWithScheduledText`. Core sends the exact bounded
assignment JSON with `X-Orpheus-Occurrence-Verify-{Key-ID,Schedule,Occurrence,
Body-SHA256,Challenge,Issued-At,MAC}`. Use fixed `Content-Length`, canonical
Unix seconds within ten seconds, exact POST path, no encodings or redirects.
The HMAC covers `orpheus.telegram.occurrence-confirm.body.v1` + NUL + compact
JSON array of `[method,path,source,workspace,key-id,schedule,occurrence,body-sha256,
challenge,issued-at,length]`, with each entry a string. After the ordinary
connector bearer and scoped HMAC pass, the SDK reserves the challenge locally,
limits concurrent large reads and sets a short connection-bound read deadline.
Enrollment lookup is bounded to two concurrent calls and two seconds; only
read-only current operator lookup is allowed. Freshness is checked again after
lookup, at nonce reservation, and before the scheduled callback.
The new witness verifies the actual body hash, scope and signed bytes and calls
only the scheduled input verifier. The standard unconfigured witness rejects
this feature and keeps its 2 MiB limit. Provision both peers before enabling it.

Scheduled private-group shape uses no fabricated human update. Signed marker,
`InvocationID=occurrence_id`, `UpdateID=0`, opaque `space-schedule:<schedule_id>`
and `space-occurrence:<occurrence_id>`, plus the exact real DM actor and managed
policy audience, identify this separate class. Legacy human private-group rules
are unchanged; the original requirement for a dedicated session and exact
message equality also applies. Do not opt in until the real scheduler, Box
signer and Telegram witness are jointly verified, including their failure paths.
