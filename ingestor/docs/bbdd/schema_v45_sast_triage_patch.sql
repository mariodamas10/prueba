-- Patch SAST identity, generic triage and code evidence on top of schema_v45.sql.
-- Safe to run once on an existing development database.

ALTER TABLE sast_finding
    ADD COLUMN IF NOT EXISTS fingerprint CHAR(64),
    ADD COLUMN IF NOT EXISTS fingerprint_algorithm VARCHAR(120);

ALTER TABLE sast_finding_location
    ADD COLUMN IF NOT EXISTS snippet TEXT,
    ADD COLUMN IF NOT EXISTS snippet_start_line INTEGER,
    ADD COLUMN IF NOT EXISTS snippet_end_line INTEGER;

CREATE TABLE IF NOT EXISTS finding_triage (
    id             UUID           PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id     UUID           NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    finding_type   VARCHAR(40)    NOT NULL,
    fingerprint    CHAR(64)       NOT NULL,
    status         finding_status NOT NULL,
    comment        TEXT,
    reviewed_by    VARCHAR(160),
    reviewed_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ    NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ    NOT NULL DEFAULT now(),
    CONSTRAINT uq_finding_triage_identity UNIQUE (project_id, finding_type, fingerprint)
);

INSERT INTO finding_triage (
    project_id,
    finding_type,
    fingerprint,
    status,
    created_at,
    updated_at
)
SELECT DISTINCT
    ae.project_id,
    'sast',
    sf.fingerprint,
    sf.status,
    now(),
    now()
FROM sast_finding sf
JOIN tool_run tr ON tr.id = sf.tool_run_id
JOIN analysis_execution ae ON ae.id = tr.execution_id
WHERE sf.fingerprint IS NOT NULL
  AND sf.status <> 'new'
ON CONFLICT (project_id, finding_type, fingerprint) DO NOTHING;

DROP INDEX IF EXISTS idx_sastf_status;
ALTER TABLE sast_finding DROP COLUMN IF EXISTS status;

CREATE INDEX IF NOT EXISTS idx_sastf_fingerprint ON sast_finding (fingerprint);
CREATE INDEX IF NOT EXISTS idx_finding_triage_identity
    ON finding_triage (project_id, finding_type, fingerprint);
