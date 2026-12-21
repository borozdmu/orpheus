-- name: DeliveryAttempts :many
SELECT DISTINCT ON (o.run_id, o.kind) o.id, o.run_id, o.kind, o.status, o.parameters, o.result
FROM operations o
JOIN runs r ON r.session_id = o.session_id AND r.id = o.run_id
WHERE r.id = ANY(sqlc.arg(run_ids)::uuid[]) AND starts_with(o.kind, 'mattermost_delivery:')
ORDER BY o.run_id, o.kind, o.created_at DESC, o.id;
