-- +goose Up
CREATE TABLE scheduled_occurrence_admissions (
    occurrence_id uuid PRIMARY KEY,
    schedule_id uuid NOT NULL,
    space_deployment_id uuid NOT NULL,
    dispatch_epoch uuid NOT NULL,
    owner_id text NOT NULL,
    owner_generation bigint NOT NULL CHECK (owner_generation >= 0),
    registration_digest text NOT NULL CHECK (registration_digest ~ '^[0-9a-f]{64}$'),
    target_digest text NOT NULL CHECK (target_digest ~ '^[0-9a-f]{64}$'),
    intent_sha256 text NOT NULL CHECK (intent_sha256 ~ '^[0-9a-f]{64}$'),
    request_key uuid NOT NULL UNIQUE,
    session_id uuid NOT NULL REFERENCES sessions(id),
    run_id uuid NOT NULL UNIQUE REFERENCES runs(id),
    accepted_at timestamptz NOT NULL
);
CREATE INDEX scheduled_occurrence_admissions_session_idx ON scheduled_occurrence_admissions(session_id);

-- +goose Down
DROP TABLE scheduled_occurrence_admissions;
