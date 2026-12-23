-- +goose Up
-- Cancelling runs still occupy the session but cannot start new service work.
CREATE VIEW orpheus_service_active_runs WITH (security_barrier = true) AS
SELECT session_id, id AS run_id
FROM runs
WHERE status IN ('accepted', 'starting', 'running', 'finalizing')
  AND cancel_requested_at IS NULL
  AND created_at > timestamptz '0001-01-01 00:00:00+00'
  AND created_at <= now() + interval '1 minute';

REVOKE ALL ON orpheus_service_active_runs FROM PUBLIC;

-- +goose Down
-- Restore dependent service views first. Never cascade into their grants.
DROP VIEW orpheus_service_active_runs;
