BEGIN;

CREATE TABLE IF NOT EXISTS ai_triage_assessment (
    id                  UUID PRIMARY KEY,
    finding_type        VARCHAR(40) NOT NULL,
    sca_finding_id      UUID REFERENCES sca_finding(id) ON DELETE CASCADE,
    sast_finding_id     UUID REFERENCES sast_finding(id) ON DELETE CASCADE,
    sast_location_id    UUID REFERENCES sast_finding_location(id) ON DELETE CASCADE,
    model_name          VARCHAR(200) NOT NULL,
    prompt_version      VARCHAR(80) NOT NULL,
    context_sha256      CHAR(64) NOT NULL,
    assessment          JSONB NOT NULL,
    input_tokens        INTEGER,
    output_tokens       INTEGER,
    total_duration_ms   BIGINT,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT ck_ai_triage_assessment_subject
        CHECK (
            (
                finding_type = 'sca'
                AND sca_finding_id IS NOT NULL
                AND sast_finding_id IS NULL
                AND sast_location_id IS NULL
            )
            OR
            (
                finding_type = 'sast'
                AND sca_finding_id IS NULL
                AND sast_finding_id IS NOT NULL
            )
        )
);

CREATE INDEX IF NOT EXISTS idx_ai_triage_sca_finding_created
    ON ai_triage_assessment (sca_finding_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_ai_triage_sast_finding_created
    ON ai_triage_assessment (sast_finding_id, created_at DESC);

GRANT SELECT, INSERT ON ai_triage_assessment TO cipherbit_backend;
GRANT SELECT ON ai_triage_assessment TO cipherbit_ingestor;

COMMIT;
