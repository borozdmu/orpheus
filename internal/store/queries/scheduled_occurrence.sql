-- name: GetOccurrenceAdmission :one
SELECT * FROM scheduled_occurrence_admissions WHERE occurrence_id = $1;

-- name: ScheduledOccurrenceSession :one
SELECT EXISTS(SELECT 1 FROM scheduled_occurrence_admissions WHERE session_id = $1);

-- name: MatchesOccurrenceSession :one
SELECT EXISTS(SELECT 1 FROM scheduled_occurrence_admissions WHERE session_id = $1 AND schedule_id = $2
  AND space_deployment_id = $3 AND dispatch_epoch = $4 AND registration_digest = $5 AND target_digest = $6 AND owner_id = $7 AND owner_generation = $8);

-- name: InsertOccurrenceAdmission :exec
INSERT INTO scheduled_occurrence_admissions (occurrence_id, schedule_id, space_deployment_id, dispatch_epoch,
  registration_digest, target_digest, intent_sha256, request_key, session_id, run_id, accepted_at, owner_id, owner_generation)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13);

-- name: EnableScheduledOccurrenceAdmission :exec
SELECT set_config('orpheus.scheduled_occurrence_session', sqlc.arg(allowed_session)::text, true);
