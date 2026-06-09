BEGIN;

ALTER TABLE artifact
    ADD COLUMN IF NOT EXISTS evidence JSONB;

COMMENT ON COLUMN artifact.evidence IS
    'Sobre JSONB versionado con contenido JSON estructurado o texto UTF-8. '
    'Es NULL para binarios, corpus, firmware y formatos comprimidos.';

COMMIT;
