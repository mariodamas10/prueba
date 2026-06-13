BEGIN;

ALTER TABLE vulnerability_bundle
    ADD COLUMN IF NOT EXISTS nvd_context_path TEXT,
    ADD COLUMN IF NOT EXISTS nvd_context_sha256 CHAR(64);

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM vulnerability_bundle
        GROUP BY bundle_name, bundle_version
        HAVING count(DISTINCT sha256) > 1
    ) THEN
        RAISE EXCEPTION
            'Cannot make vulnerability bundles immutable: an identity has multiple checksums';
    END IF;
END
$$;

CREATE TEMP TABLE duplicate_vulnerability_bundle ON COMMIT DROP AS
SELECT duplicate.id AS duplicate_id, canonical.id AS canonical_id
FROM (
    SELECT
        id,
        bundle_name,
        bundle_version,
        row_number() OVER (
            PARTITION BY bundle_name, bundle_version
            ORDER BY imported_at DESC NULLS LAST, generated_at DESC, id DESC
        ) AS position
    FROM vulnerability_bundle
) AS duplicate
JOIN (
    SELECT DISTINCT ON (bundle_name, bundle_version)
        id,
        bundle_name,
        bundle_version
    FROM vulnerability_bundle
    ORDER BY
        bundle_name,
        bundle_version,
        imported_at DESC NULLS LAST,
        generated_at DESC,
        id DESC
) AS canonical
  ON canonical.bundle_name = duplicate.bundle_name
 AND canonical.bundle_version = duplicate.bundle_version
WHERE duplicate.position > 1;

UPDATE analysis_execution AS execution
SET vulnerability_bundle_id = duplicate.canonical_id
FROM duplicate_vulnerability_bundle AS duplicate
WHERE execution.vulnerability_bundle_id = duplicate.duplicate_id;

DELETE FROM vulnerability_bundle AS bundle
USING duplicate_vulnerability_bundle AS duplicate
WHERE bundle.id = duplicate.duplicate_id;

ALTER TABLE vulnerability_bundle
    DROP CONSTRAINT IF EXISTS uq_vulnerability_bundle_identity,
    ADD CONSTRAINT uq_vulnerability_bundle_identity
        UNIQUE (bundle_name, bundle_version);

ALTER TABLE sca_finding
    DROP COLUMN IF EXISTS evidence;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'sca_finding'
          AND column_name = 'scanner_match_details'
    ) AND NOT EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'sca_finding'
          AND column_name = 'scanner_evidence'
    ) THEN
        ALTER TABLE sca_finding
            RENAME COLUMN scanner_match_details TO scanner_evidence;
    ELSE
        ALTER TABLE sca_finding
            ADD COLUMN IF NOT EXISTS scanner_evidence JSONB;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'sca_finding'
          AND column_name = 'scanner_match_details'
    ) THEN
        EXECUTE
            'UPDATE sca_finding
             SET scanner_evidence = COALESCE(scanner_evidence, scanner_match_details)';
        ALTER TABLE sca_finding
            DROP COLUMN scanner_match_details;
    END IF;
END
$$;

COMMENT ON COLUMN sca_finding.scanner_evidence IS
    'Evidencia estructurada y acotada reportada por el escáner para justificar la coincidencia.';

ALTER TABLE ai_triage_assessment
    ADD COLUMN IF NOT EXISTS vulnerability_bundle_id UUID
        REFERENCES vulnerability_bundle(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS context_snapshot JSONB;

UPDATE ai_triage_assessment
SET context_snapshot = '{}'::jsonb
WHERE context_snapshot IS NULL;

ALTER TABLE ai_triage_assessment
    ALTER COLUMN context_snapshot SET NOT NULL,
    DROP CONSTRAINT IF EXISTS uq_ai_triage_assessment_identity,
    DROP CONSTRAINT IF EXISTS uq_ai_triage_assessment_context,
    ADD CONSTRAINT uq_ai_triage_assessment_context
        UNIQUE (project_id, fingerprint, context_sha256, model_name, prompt_version);

CREATE INDEX IF NOT EXISTS idx_ai_triage_identity_created
    ON ai_triage_assessment (project_id, fingerprint, created_at DESC);

COMMIT;
