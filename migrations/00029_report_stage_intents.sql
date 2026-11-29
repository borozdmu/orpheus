-- +goose Up
CREATE TABLE report_stage_intents (
    invocation_id uuid PRIMARY KEY,
    job_id uuid NOT NULL,
    previous_invocation_id uuid,
    binding_sha256 text NOT NULL,
    assignment_digest text NOT NULL,
    connector text NOT NULL,
    source text NOT NULL,
    provider_config jsonb NOT NULL
);

CREATE UNIQUE INDEX report_job_one_root ON report_stage_intents (job_id) WHERE previous_invocation_id IS NULL;

-- +goose Down
DROP TABLE report_stage_intents;
