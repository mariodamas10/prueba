-- Patch: persistencia de evaluaciones manuales de controles de seguridad
-- Modelo: proyecto + version de catalogo + control_id
-- No almacena estados derivados de controles automaticos/semiautomaticos.

DO $$
BEGIN
    CREATE TYPE security_control_status AS ENUM (
        'fulfilled',
        'partial',
        'not_fulfilled',
        'not_evaluated'
    );
EXCEPTION
    WHEN duplicate_object THEN NULL;
END
$$;

CREATE TABLE IF NOT EXISTS security_control_manual_assessment (
    id                UUID                    PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id        UUID                    NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    catalog_version   VARCHAR(40)             NOT NULL,
    control_id        VARCHAR(40)             NOT NULL,
    status            security_control_status NOT NULL DEFAULT 'not_evaluated',
    evidence_note     TEXT,
    reviewer_comment  TEXT,
    reviewed_by       VARCHAR(160),
    reviewed_at       TIMESTAMPTZ             NOT NULL DEFAULT now(),
    created_at        TIMESTAMPTZ             NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ             NOT NULL DEFAULT now(),

    CONSTRAINT uq_security_control_manual_assessment
        UNIQUE (project_id, catalog_version, control_id)
);

CREATE INDEX IF NOT EXISTS idx_scma_project_catalog
    ON security_control_manual_assessment (project_id, catalog_version);

COMMENT ON TABLE security_control_manual_assessment IS 'Evaluacion persistente, por proyecto, de controles de seguridad manuales. No almacena estados derivados de controles automaticos para evitar stale data.';
COMMENT ON COLUMN security_control_manual_assessment.catalog_version IS 'Version del catalogo de controles contra la que se realizo la evaluacion manual.';
COMMENT ON COLUMN security_control_manual_assessment.control_id IS 'Identificador estable del control manual del catalogo, por ejemplo CTL-GOV-01.';
COMMENT ON COLUMN security_control_manual_assessment.status IS 'Estado asignado por el auditor: fulfilled, partial, not_fulfilled o not_evaluated.';
COMMENT ON COLUMN security_control_manual_assessment.evidence_note IS 'Referencia humana a evidencia documental: acta, decision registrada, ruta interna, enlace o justificacion.';

