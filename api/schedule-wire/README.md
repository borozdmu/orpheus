# Schedule assignment snapshot wire experiment

This is a **data format**, not an authenticated protocol or an authorization decision. No listener, client, credential, policy check, route proof, replay store or production integration is added. Parsing and request correlation return an `Unattested` value; they do not prove that Core sent it or that a user may manage a schedule. Never log the payload or derived objects: they contain personal identifiers and audience metadata. Go `String`/`GoString` redaction is best-effort only: exported fields, aliases, JSON, reflection and memory dumps can still expose those values.

## Source and fields

A future trusted Core boundary may project only the listed fields from its persisted signed assignment, grant and run snapshot. `FromLocalSnapshot` makes an explicit field-by-field copy from `store.LocalScheduleAssignmentSnapshot`; it does not verify how the caller obtained that Go value. It never includes a prompt, attachments, message, receipt, access token, service secret or source data. `delivery` and `policy` are separate: each contains `actor`, `audience` and `readers`, preserving identity namespace, transport ID, principal ID and nullable bot ID. The codec does not assert that a person or bot is currently admitted. Provider must independently verify identity mappings, bot ownership, current audience and policy before any decision.

`snapshot.schema.json` defines the shape. Additional decoder rules, including UTF-8 byte lengths, signed integer range, duplicate identities, actor-in-readers, the allowed audience kind/channel combinations, calendar validity and the 60-second maximum lifetime, are mandatory. `groups` is always an array: a nil Core exact-audience group list is encoded as `[]`, never `null`; team-current requires nonempty groups. `bot_id` is present and `null` for a human. The version is `schedule_assignment.v1`; an unknown version fails closed. No format compatibility with the current in-process Python types is implied without an explicit adapter and further review.

## Canonical correlation values

- UUIDs are nonzero, canonical lowercase hyphenated strings.
- `challenge` is exactly 32 nonzero bytes encoded as 64 lowercase hexadecimal characters. It is an echo, not a signature.
- `assignment_digest` is 64 lowercase hexadecimal characters.
- Timestamps are UTC only, exactly `YYYY-MM-DDTHH:MM:SS.ffffffZ`, with years 1000–9999 and six fractional digits. The Core projection floors source times to microseconds; the expiry is never extended. `expires_at` must be later than `observed_at` and no more than 60 seconds later.
- Correlation compares request ID, invocation, credential ID, digest and challenge with caller-owned expectations. It rejects expiry and an observation more than five seconds in the future. It **does not consume** the challenge: repeated correlation is intentionally possible and must never be treated as replay protection.
- JSON is UTF-8, max 1 MiB, with exactly the declared case-sensitive keys. Unknown, missing, duplicate and case-aliased fields are rejected, including nested fields and JSON-escaped duplicate keys. Unpaired surrogate escapes are rejected. Valid UTF-16 surrogate pairs and their equivalent literal UTF-8 forms are accepted identically; an escaped backslash followed by `u` remains literal text.

## Shared evidence and limits

`testdata/schedule-wire/golden.json` is the single synthetic fixture set consumed by both implementations. It covers ordinary and private-group projections, team audiences, Unicode, duplicate/unknown/case aliases, invalid time and challenge, malformed identifiers and extra personal fields. The Go test additionally projects a synthetic local Core snapshot and compares it with the same fixture; Python tests decode that fixture. Neither uses production data.

Before any network use, specify and implement the separately authenticated tenant-bound service, independent key/caller binding, lifecycle and rotation, challenge generation and atomic one-shot consumption, secure PII handling, strict codec integration and cross-service fixtures, fresh identity/roster/route/ACL checks, auditable denial, and action-boundary revocation semantics. Existing local snapshots have a known revocation race. The codec does not validate semantic relationships between `kind`, retained state and the two sides: even an `ordinary` value with different delivery and policy audiences can decode. The trusted consumer must validate these relationships against the authenticated signed assignment, not trust the label. Private-group and bot data here are representable but are not approved or enabled for schedule management. Any unavailable check must fail closed.
