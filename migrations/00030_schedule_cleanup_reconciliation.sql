-- +goose Up
ALTER TABLE run_service_credentials ADD COLUMN schedule_cleanup_retry_at timestamptz;
ALTER TABLE run_service_credentials ADD CONSTRAINT schedule_cleanup_requires_revoked_token
    CHECK (schedule_cleanup_retry_at IS NULL OR revoked_at IS NOT NULL);
CREATE INDEX run_service_credentials_schedule_cleanup_due
    ON run_service_credentials (schedule_cleanup_retry_at, run_id)
    WHERE schedule_cleanup_retry_at IS NOT NULL;

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM run_service_credentials WHERE schedule_cleanup_retry_at IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot remove schedule cleanup reconciliation while pending rows remain';
    END IF;
END $$;
-- +goose StatementEnd
DROP INDEX run_service_credentials_schedule_cleanup_due;
ALTER TABLE run_service_credentials DROP CONSTRAINT schedule_cleanup_requires_revoked_token;
ALTER TABLE run_service_credentials DROP COLUMN schedule_cleanup_retry_at;
