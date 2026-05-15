-- =============================================================================
-- Migration: manual-manifest naming and detection_phase cleanup
-- Applies to an existing v4.5 PostgreSQL schema.
-- =============================================================================

BEGIN;

-- source_type: vendor_manifest -> manual_manifest
ALTER TYPE source_type RENAME TO source_type_old;
CREATE TYPE source_type AS ENUM (
    'syft_sbom',
    'emba_sbom',
    'manual_manifest',
    'manual_review',
    'external',
    'other'
);

ALTER TABLE component_source_evidence
    ALTER COLUMN source_type TYPE source_type
    USING (
        CASE source_type::text
            WHEN 'vendor_manifest' THEN 'manual_manifest'
            ELSE source_type::text
        END
    )::source_type;

DROP TYPE source_type_old;

-- detection_phase: remove binary/runtime from the model.
-- Existing rows using those retired phases are folded into sbom before the enum
-- is recreated, preserving findings instead of failing the migration.
ALTER TYPE detection_phase RENAME TO detection_phase_old;
CREATE TYPE detection_phase AS ENUM (
    'source',
    'sbom',
    'vendoring',
    'firmware',
    'unknown'
);

ALTER TABLE sca_finding
    ALTER COLUMN detection_phase TYPE detection_phase
    USING (
        CASE detection_phase::text
            WHEN 'binary' THEN 'sbom'
            WHEN 'runtime' THEN 'sbom'
            ELSE detection_phase::text
        END
    )::detection_phase;

DROP TYPE detection_phase_old;

COMMIT;
