BEGIN;

DROP TABLE IF EXISTS legacy_ai_triage_assessment;
DROP TABLE IF EXISTS ai_triage_assessment;

CREATE TABLE IF NOT EXISTS sca_deterministic_assessment (
    id                      UUID PRIMARY KEY,
    project_id              UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    fingerprint             CHAR(64) NOT NULL,
    sca_finding_id          UUID REFERENCES sca_finding(id) ON DELETE SET NULL,
    vulnerability_bundle_id UUID REFERENCES vulnerability_bundle(id) ON DELETE SET NULL,
    rule_version            VARCHAR(80) NOT NULL,
    context_sha256          CHAR(64) NOT NULL,
    context_snapshot        JSONB NOT NULL,
    evaluation              JSONB NOT NULL,
    created_at              TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_sca_deterministic_assessment_context
        UNIQUE NULLS NOT DISTINCT (
            project_id,
            fingerprint,
            vulnerability_bundle_id,
            context_sha256,
            rule_version
        )
);

COMMENT ON TABLE sca_deterministic_assessment IS
    'Evaluaciones SCA deterministas, explicables y versionadas. No modifican la decisión humana almacenada en finding_triage.';

CREATE INDEX IF NOT EXISTS idx_sca_deterministic_finding_created
    ON sca_deterministic_assessment (sca_finding_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_sca_deterministic_identity_created
    ON sca_deterministic_assessment (project_id, fingerprint, created_at DESC);

GRANT SELECT, INSERT ON sca_deterministic_assessment TO cipherbit_backend;
GRANT SELECT ON sca_deterministic_assessment TO cipherbit_ingestor;

COMMIT;
