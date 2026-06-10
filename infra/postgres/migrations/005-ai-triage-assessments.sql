BEGIN;

CREATE TABLE IF NOT EXISTS ai_triage_assessment (
    id                  UUID PRIMARY KEY,
    project_id          UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    fingerprint         CHAR(64) NOT NULL,
    sca_finding_id      UUID REFERENCES sca_finding(id) ON DELETE SET NULL,
    model_name          VARCHAR(200) NOT NULL,
    prompt_version      VARCHAR(80) NOT NULL,
    context_sha256      CHAR(64) NOT NULL,
    assessment          JSONB NOT NULL,
    input_tokens        INTEGER,
    output_tokens       INTEGER,
    total_duration_ms   BIGINT,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_ai_triage_assessment_identity
        UNIQUE (project_id, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_ai_triage_sca_finding_created
    ON ai_triage_assessment (sca_finding_id, created_at DESC);

GRANT SELECT, INSERT ON ai_triage_assessment TO cipherbit_backend;
GRANT SELECT ON ai_triage_assessment TO cipherbit_ingestor;

COMMIT;
