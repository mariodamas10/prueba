BEGIN;

ALTER TABLE ai_triage_assessment
    ADD COLUMN IF NOT EXISTS project_id UUID,
    ADD COLUMN IF NOT EXISTS fingerprint CHAR(64);

UPDATE ai_triage_assessment AS assessment
SET
    project_id = execution.project_id,
    fingerprint = finding.fingerprint
FROM sca_finding AS finding
JOIN tool_run AS run
  ON run.id = finding.tool_run_id
JOIN analysis_execution AS execution
  ON execution.id = run.execution_id
WHERE assessment.sca_finding_id = finding.id
  AND (
      assessment.project_id IS NULL
      OR assessment.fingerprint IS NULL
  );

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'ai_triage_assessment'
          AND column_name = 'finding_type'
    ) THEN
        DELETE FROM ai_triage_assessment
        WHERE finding_type <> 'sca'
           OR sca_finding_id IS NULL;
    END IF;
END
$$;

DELETE FROM ai_triage_assessment
WHERE project_id IS NULL
   OR fingerprint IS NULL;

WITH ranked AS (
    SELECT
        id,
        row_number() OVER (
            PARTITION BY project_id, fingerprint
            ORDER BY created_at DESC, id DESC
        ) AS position
    FROM ai_triage_assessment
)
DELETE FROM ai_triage_assessment AS assessment
USING ranked
WHERE assessment.id = ranked.id
  AND ranked.position > 1;

DROP INDEX IF EXISTS idx_ai_triage_sast_finding_created;

ALTER TABLE ai_triage_assessment
    DROP CONSTRAINT IF EXISTS ck_ai_triage_assessment_subject,
    DROP CONSTRAINT IF EXISTS ai_triage_assessment_sca_finding_id_fkey,
    DROP COLUMN IF EXISTS sast_location_id,
    DROP COLUMN IF EXISTS sast_finding_id,
    DROP COLUMN IF EXISTS finding_type;

ALTER TABLE ai_triage_assessment
    ALTER COLUMN project_id SET NOT NULL,
    ALTER COLUMN fingerprint SET NOT NULL,
    ALTER COLUMN sca_finding_id DROP NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'ai_triage_assessment_sca_finding_id_fkey'
          AND conrelid = 'ai_triage_assessment'::regclass
    ) THEN
        ALTER TABLE ai_triage_assessment
            ADD CONSTRAINT ai_triage_assessment_sca_finding_id_fkey
            FOREIGN KEY (sca_finding_id) REFERENCES sca_finding(id) ON DELETE SET NULL;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'ai_triage_assessment_project_id_fkey'
          AND conrelid = 'ai_triage_assessment'::regclass
    ) THEN
        ALTER TABLE ai_triage_assessment
            ADD CONSTRAINT ai_triage_assessment_project_id_fkey
            FOREIGN KEY (project_id) REFERENCES project(id) ON DELETE CASCADE;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'uq_ai_triage_assessment_identity'
          AND conrelid = 'ai_triage_assessment'::regclass
    ) THEN
        ALTER TABLE ai_triage_assessment
            ADD CONSTRAINT uq_ai_triage_assessment_identity
            UNIQUE (project_id, fingerprint);
    END IF;
END
$$;

CREATE INDEX IF NOT EXISTS idx_ai_triage_sca_finding_created
    ON ai_triage_assessment (sca_finding_id, created_at DESC);

COMMIT;
