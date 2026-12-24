-- name: GetServiceCredentials :one
SELECT * FROM run_service_credentials WHERE run_id = $1;

-- name: ScheduleRollbackUnsettled :one
-- A session can have no provider at all. Once it has a grant, a missing
-- run's grant cannot prove that the original session was unprotected.
SELECT EXISTS (
    SELECT FROM run_service_credentials c
    LEFT JOIN runs r ON r.id = c.run_id
    LEFT JOIN sessions s ON s.id = r.session_id
    WHERE s.id IS NULL OR r.number < 1 OR r.status NOT IN ('completed','failed','cancelled')
       OR c.revoked_at IS NULL OR c.revocation_retry_at IS NOT NULL
       OR c.schedule_cleanup_retry_at IS NOT NULL
) OR EXISTS (
    SELECT FROM runs r LEFT JOIN run_service_credentials c ON c.run_id = r.id
    GROUP BY r.session_id HAVING count(c.run_id) > 0 AND count(c.run_id) <> count(*)
) AS unsettled;

-- name: ScheduleRollbackGrants :many
-- Read every sealed state, even when the public projection has no assignment.
SELECT r.session_id, r.number, sqlc.embed(c)
FROM runs r JOIN run_service_credentials c ON c.run_id = r.id
WHERE (r.session_id, r.number) > (sqlc.arg(after_session)::uuid, sqlc.arg(after_number)::int)
ORDER BY r.session_id, r.number
LIMIT 100;

-- name: InsertServiceCredentials :exec
INSERT INTO run_service_credentials (run_id, access_context, scopes, ciphertext, invocation_id)
VALUES ($1, $2, $3, $4, $5);

-- name: UpdateServiceCredentials :exec
UPDATE run_service_credentials SET ciphertext = $2 WHERE run_id = $1;

-- name: InsertInputSubject :exec
INSERT INTO run_input_subjects (message_id, subject) VALUES ($1, $2);

-- name: InvocationAccepted :one
SELECT EXISTS(SELECT 1 FROM run_service_credentials WHERE invocation_id = $1);

-- name: PendingCredentialRevocations :many
SELECT r.session_id, c.run_id,
       (r.status = 'completed' AND r.cancel_requested_at IS NULL
        AND r.stop_reason IS NULL AND r.stop_method IS NULL) AS natural_completion
FROM run_service_credentials c JOIN runs r ON r.id=c.run_id
WHERE c.revoked_at IS NULL
AND (c.revocation_retry_at IS NULL OR c.revocation_retry_at <= now())
AND (r.status IN ('completed','failed','cancelled') OR r.cancel_requested_at IS NOT NULL)
-- Route the queue by an already persisted hint only; never grant authority here.
AND (r.status = 'completed' AND r.cancel_requested_at IS NULL
     AND r.stop_reason IS NULL AND r.stop_method IS NULL
     AND COALESCE(c.access_context->'assignment'->'schedule_text' <> 'null'::jsonb, false)) = sqlc.arg(schedule_lane)::boolean
ORDER BY COALESCE(c.revocation_retry_at, r.created_at), c.run_id LIMIT 100;

-- name: DeferCredentialRevocation :exec
UPDATE run_service_credentials SET revocation_retry_at = now() + interval '30 seconds'
WHERE run_id = $1 AND revoked_at IS NULL;

-- name: MarkCredentialsRevoked :exec
UPDATE run_service_credentials SET revoked_at=now(), revocation_retry_at=NULL WHERE run_id=$1;

-- name: MarkScheduleCleanupPending :execrows
UPDATE run_service_credentials
SET revoked_at = now(), revocation_retry_at = NULL, schedule_cleanup_retry_at = now()
WHERE run_id = $1 AND invocation_id = $2 AND revoked_at IS NULL;

-- name: PendingScheduleCleanup :many
SELECT r.session_id, c.run_id
FROM run_service_credentials c JOIN runs r ON r.id = c.run_id
WHERE c.schedule_cleanup_retry_at <= now()
ORDER BY c.schedule_cleanup_retry_at, c.run_id LIMIT 100;

-- name: DeferScheduleCleanup :exec
UPDATE run_service_credentials SET schedule_cleanup_retry_at = now() + interval '15 seconds'
WHERE run_id = $1 AND schedule_cleanup_retry_at IS NOT NULL;

-- name: ClearScheduleCleanup :exec
UPDATE run_service_credentials SET schedule_cleanup_retry_at = NULL
WHERE run_id = $1 AND schedule_cleanup_retry_at IS NOT NULL;

-- name: InvocationRun :one
SELECT r.session_id, r.id, r.status, r.created_at, r.cancel_requested_at
FROM runs r JOIN run_service_credentials c ON c.run_id=r.id
WHERE c.invocation_id=$1 AND c.revoked_at IS NULL;

-- name: LockScheduleInvocationRun :one
-- Called after locking the session; hold the credential row against local revocation.
SELECT r.session_id, r.id, r.status, r.cancel_requested_at
FROM runs r JOIN run_service_credentials c ON c.run_id=r.id
WHERE c.invocation_id=$1 AND c.revoked_at IS NULL
FOR SHARE OF c;

-- name: ReportInvocationRun :one
-- Report receipts can outlive the short token of a completed stage.
SELECT r.session_id, r.id, r.status, r.agent_status, r.cancel_requested_at, r.stop_reason, r.stop_method, r.finished_at
FROM runs r JOIN run_service_credentials c ON c.run_id=r.id
WHERE c.invocation_id=$1;

-- name: IsAcceptedReportRun :one
SELECT EXISTS (
    SELECT 1 FROM run_service_credentials c JOIN report_stage_intents i USING (invocation_id)
    WHERE c.run_id = $1 AND i.assignment_digest <> ''
);

-- name: RememberReportStageIntent :execrows
INSERT INTO report_stage_intents
    (invocation_id, job_id, previous_invocation_id, binding_sha256, assignment_digest, connector, source, provider_config)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (invocation_id) DO UPDATE SET assignment_digest = EXCLUDED.assignment_digest
WHERE report_stage_intents.assignment_digest = EXCLUDED.assignment_digest
AND report_stage_intents.provider_config = EXCLUDED.provider_config;

-- name: GetReportStageIntent :one
SELECT * FROM report_stage_intents WHERE invocation_id = $1;

-- name: RememberReportCancellation :exec
-- A cancellation receipt can reach Core before the connector's create request.
-- The empty assignment digest prevents admission of that cancelled invocation.
INSERT INTO report_stage_intents
    (invocation_id, job_id, previous_invocation_id, binding_sha256, assignment_digest, connector, source, provider_config)
VALUES ($1,$2,$3,$4,'',$5,$6,$7)
ON CONFLICT DO NOTHING;
