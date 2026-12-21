-- name: DeliveryAttempts :many
SELECT DISTINCT ON (o.run_id, o.kind) o.id, o.run_id, o.kind, o.status, o.parameters, o.result
FROM operations o
JOIN runs r ON r.session_id = o.session_id AND r.id = o.run_id
WHERE r.id = ANY(sqlc.arg(run_ids)::uuid[]) AND starts_with(o.kind, 'mattermost_delivery:')
ORDER BY o.run_id, o.kind, o.created_at DESC, o.id;

-- Mutate serializes inserts for the session, but now() is frozen before
-- acquiring the lock. Keep retries strictly ordered even on a clock rollback.
-- name: CreateDeliveryOperation :one
INSERT INTO operations AS o(id, session_id, run_id, kind, parameters, created_at)
VALUES($1, $2, $3, $4, '{}', GREATEST(clock_timestamp(), sqlc.arg(previous_at)::timestamptz + INTERVAL '1 microsecond'))
RETURNING o.*;
