-- name: RecordModelRefusal :execrows
INSERT INTO operations (id, session_id, kind, status, parameters)
VALUES ($1, $2, 'mattermost_model_refusal', 'failed', $3);

-- name: ModelRefusals :many
SELECT session_id, parameters FROM operations
WHERE session_id = ANY(sqlc.arg(session_ids)::uuid[])
  AND kind = 'mattermost_model_refusal' AND status = 'failed'
ORDER BY session_id, created_at, id;

-- Recovery may use another session, a different batch or a new request key.
-- name: MatchingModelRefusals :many
SELECT o.parameters FROM operations o JOIN sessions s ON s.id = o.session_id
WHERE s.namespace = sqlc.arg(namespace)::text AND s.external_key = sqlc.arg(external_key)::text
  AND o.kind = 'mattermost_model_refusal' AND o.status = 'failed'
  AND EXISTS (
      SELECT 1 FROM jsonb_array_elements(o.parameters->'versions') AS v
      WHERE v->>'id' = ANY(sqlc.arg(trigger_ids)::text[])
  );
