-- name: ReconcileRuns :many
SELECT r.*
FROM runs r
WHERE session_id = $1 AND (status IN ('accepted', 'starting', 'running', 'cancelling') OR native_turn_id = ANY(sqlc.arg(turn_ids)::text[]))
ORDER BY number;

-- name: ToolMetadata :many
SELECT id, session_id, run_id, name, input, status, output_completeness, truncation_reason, native_key, registered_sequence, position, created_at,(result IS NOT NULL)::boolean AS has_result, result_digest
FROM tool_calls
WHERE session_id = $1 AND native_key = ANY(sqlc.arg(native_keys)::text[]);

-- name: ReconcileOperations :many
SELECT o.*
FROM operations o
WHERE session_id = $1 AND kind IN ('start', 'steer') AND run_id = ANY(sqlc.arg(run_ids)::uuid[])
ORDER BY created_at;

-- name: ReconcileMessages :many
SELECT *
FROM messages
WHERE session_id = $1 AND (native_key = ANY(sqlc.arg(native_keys)::text[]) OR id = ANY(sqlc.arg(operation_message_ids)::uuid[]) OR (native_key IS NULL AND run_id = ANY(sqlc.arg(start_recovery_run_ids)::uuid[])))
ORDER BY delivery_number, registered_sequence;

-- name: ToolsByID :many
SELECT t.*
FROM tool_calls t
WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: RecoverableModelStart :one
-- A shortened terminal snapshot can omit an earlier tool or answer. A start
-- without a user message is the existing continuation of this same run.
SELECT o.result
FROM operations o
WHERE o.session_id = $1 AND o.run_id = $2 AND o.kind = 'start'
  AND o.message_id IS NOT NULL AND o.status = 'confirmed'
  AND o.result->>'turn_id' = sqlc.arg(turn_id)::text
  AND NOT EXISTS (SELECT 1 FROM tool_calls t WHERE t.run_id = o.run_id)
  AND NOT EXISTS (SELECT 1 FROM operations c WHERE c.session_id = o.session_id
      AND c.run_id = o.run_id AND c.kind = 'start' AND c.message_id IS NULL)
  AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.run_id = o.run_id AND
      ((m.role = 'user' AND m.delivery_status IS DISTINCT FROM 'delivered')
       OR (m.role = 'assistant' AND m.kind = 'answer' AND m.text ~ '[^[:space:]]')));

-- name: HasCommittedModelAnswer :one
-- Accept a saved answer only after all known actions in this turn completed.
-- Missing positions or keys cannot establish order. This never permits a retry.
SELECT (EXISTS (SELECT 1 FROM messages m
                WHERE m.run_id = sqlc.arg(run_id)::uuid AND m.role = 'assistant'
                  AND m.kind = 'answer' AND m.text ~ '[^[:space:]]'
                  AND starts_with(m.native_key, sqlc.arg(native_prefix)::text)
                  AND NOT EXISTS (SELECT 1 FROM tool_calls t WHERE t.run_id = m.run_id
                      AND (t.status = 'completed' AND starts_with(t.native_key, sqlc.arg(native_prefix)::text)
                           AND t.registered_sequence < m.registered_sequence
                           AND (t.position->>'item_index')::bigint < (m.position->>'item_index')::bigint) IS NOT TRUE))
    AND NOT EXISTS (SELECT 1 FROM messages WHERE run_id = sqlc.arg(run_id)::uuid
                    AND role = 'user' AND delivery_status IS DISTINCT FROM 'delivered'))::boolean AS saved;

-- name: ModelOutputEmpty :one
-- The final observation may omit a saved answer or an earlier tool call.
SELECT (NOT EXISTS (SELECT 1 FROM tool_calls WHERE run_id = sqlc.arg(run_id)::uuid)
    AND NOT EXISTS (SELECT 1 FROM messages WHERE run_id = sqlc.arg(run_id)::uuid AND
        ((role = 'user' AND delivery_status IS DISTINCT FROM 'delivered')
         OR (role = 'assistant' AND kind IS DISTINCT FROM 'progress' AND text ~ '[^[:space:]]'))))::boolean AS empty;
