-- +goose Up
ALTER TABLE run_service_credentials ADD COLUMN revocation_retry_at timestamptz;
CREATE INDEX run_service_credentials_revocation_due
    ON run_service_credentials (revocation_retry_at NULLS FIRST, run_id)
    WHERE revoked_at IS NULL;

-- +goose Down
DROP INDEX run_service_credentials_revocation_due;
ALTER TABLE run_service_credentials DROP COLUMN revocation_retry_at;
