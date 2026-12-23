-- name: FileScriptAttempts :many
SELECT session_id, status, parameters,
       CASE WHEN status = 'failed' AND result = '{"reason":"service_scope_changed"}'::jsonb
            THEN result->>'reason' ELSE '' END::text AS reason
FROM operations
WHERE session_id = ANY(sqlc.arg(session_ids)::uuid[]) AND kind = 'mattermost_file_scripts'
ORDER BY session_id, created_at, id;

-- A new session for the same thread must not reopen an earlier attempt.
-- name: MatchingFileScriptAttempts :many
SELECT o.* FROM operations o JOIN sessions s ON s.id = o.session_id
WHERE s.namespace = sqlc.arg(namespace)::text AND s.external_key = sqlc.arg(external_key)::text
  AND o.kind = 'mattermost_file_scripts'
  AND (o.parameters->>'request_key' = sqlc.arg(request_key)::text
       OR jsonb_exists_any(o.parameters->'trigger_post_ids', sqlc.arg(trigger_ids)::text[]));

-- name: FileScriptInputAccepted :one
SELECT EXISTS (
    SELECT 1 FROM messages m JOIN sessions s ON s.id = m.session_id JOIN runs r ON r.id=m.run_id
    WHERE s.namespace = sqlc.arg(namespace)::text AND s.external_key = sqlc.arg(external_key)::text
      AND m.role = 'user' AND jsonb_exists_any(m.metadata->'trigger_post_ids', sqlc.arg(trigger_ids)::text[])
      -- Match the connector's transfer of a clarification rejected before delivery.
      AND (m.delivery_status = 'rejected' AND m.error->>'code' = 'run_finished_before_delivery'
           AND m.metadata->>'submission_kind' = 'clarification'
           AND r.status = 'completed' AND r.stop_reason IS DISTINCT FROM 'token_limit') IS NOT TRUE
);

-- name: TransitionFileScriptAttempt :execrows
UPDATE operations
SET status = sqlc.arg(next_status), result = sqlc.narg(outcome)
WHERE id = $1 AND session_id = $2 AND kind = 'mattermost_file_scripts'
  AND status = sqlc.arg(previous_status);
