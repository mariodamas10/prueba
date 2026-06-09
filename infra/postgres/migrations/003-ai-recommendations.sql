BEGIN;

CREATE TABLE IF NOT EXISTS ai_recommendation (
    id                  UUID PRIMARY KEY,
    finding_id          UUID NOT NULL REFERENCES sast_finding(id) ON DELETE CASCADE,
    location_id         UUID NOT NULL REFERENCES sast_finding_location(id) ON DELETE CASCADE,
    model_name          VARCHAR(200) NOT NULL,
    prompt_version      VARCHAR(80) NOT NULL,
    source_sha256       CHAR(64) NOT NULL,
    commit_sha          VARCHAR(64),
    recommendation     JSONB NOT NULL,
    input_tokens        INTEGER,
    output_tokens       INTEGER,
    total_duration_ms   BIGINT,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ai_recommendation_finding_created
    ON ai_recommendation (finding_id, created_at DESC);

GRANT SELECT, INSERT ON ai_recommendation TO cipherbit_backend;
GRANT SELECT ON ai_recommendation TO cipherbit_ingestor;

COMMIT;
