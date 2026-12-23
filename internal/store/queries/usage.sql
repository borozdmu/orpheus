-- name: RunsByNativeIDs :many
-- A continuation has no user message. Its previous turn is the confirmed
-- start of the same run, even while the continuation receipt is pending.
SELECT sqlc.embed(r), COALESCE(c.parameters->'previous_turns'->>0, '')::text AS previous_turn_id
FROM runs r
LEFT JOIN operations c ON c.session_id = r.session_id AND c.run_id = r.id
    AND c.kind = 'start' AND c.message_id IS NULL
WHERE r.session_id = sqlc.arg(session_id)
  AND (r.native_turn_id = ANY(sqlc.arg(turn_ids)::text[])
       OR c.parameters->'previous_turns'->>0 = ANY(sqlc.arg(turn_ids)::text[]))
ORDER BY r.number;
