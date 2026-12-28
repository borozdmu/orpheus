-- name: RecordSessionRefusal :execrows
INSERT INTO operations (id, session_id, kind, status, parameters)
VALUES ($1, $2, 'mattermost_session_refusal', 'failed', $3);

-- name: SessionRefusals :many
SELECT session_id, parameters, result FROM operations
WHERE session_id = ANY(sqlc.arg(session_ids)::uuid[])
  AND kind = 'mattermost_session_refusal' AND status = 'failed'
ORDER BY session_id, created_at, id;

-- The caller holds the Mattermost route lock. Even a different batch or
-- invocation must not take a refused input without reconciling its receipt.
-- name: MatchingSessionRefusals :many
SELECT o.id, o.session_id, o.parameters, o.result
FROM operations o JOIN sessions s ON s.id = o.session_id
WHERE s.namespace = sqlc.arg(namespace)::text AND s.external_key = sqlc.arg(external_key)::text
  AND o.kind = 'mattermost_session_refusal' AND o.status = 'failed'
  AND (o.parameters->>'request_key' = sqlc.arg(request_key)::text
    OR o.parameters->>'invocation_id' = sqlc.arg(invocation_id)::text
    OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(o.parameters->'versions') AS v
        WHERE v->>'id' = ANY(sqlc.arg(trigger_ids)::text[])
    ))
LIMIT 2;

-- Roll back this write together with the replacement session on any error.
-- name: ConsumeSessionRefusal :execrows
UPDATE operations SET result = '{"consumed":true}'::jsonb
WHERE id = $1 AND session_id = $2 AND kind = 'mattermost_session_refusal'
  AND status = 'failed' AND result IS NULL;
