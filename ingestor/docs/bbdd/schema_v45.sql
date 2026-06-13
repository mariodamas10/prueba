-- =============================================================================
-- DDL — Plataforma DevSecOps escalable
-- Modelo Relacional v4.5  |  PostgreSQL 14+
-- =============================================================================

-- ---------------------------------------------------------------------------
-- EXTENSIONES
-- ---------------------------------------------------------------------------
-- gen_random_uuid() es nativo en PostgreSQL >= 13.
-- En versiones anteriores sustituir por uuid_generate_v4() de uuid-ossp.
-- CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ---------------------------------------------------------------------------
-- TIPOS ENUMERADOS
-- ---------------------------------------------------------------------------

CREATE TYPE execution_type AS ENUM (
    'ci_pipeline',
    'offline_reanalysis',
    'manual_probe'
);

CREATE TYPE execution_status AS ENUM (
    'queued',
    'running',
    'success',
    'failed',
    'unstable',
    'skipped',
    'canceled',
    'timeout'
);

CREATE TYPE finding_status AS ENUM (
    'new',
    'unreviewed',
    'confirmed',
    'false_positive',
    'accepted_risk',
    'fixed'
);

CREATE TYPE security_control_status AS ENUM (
    'fulfilled',
    'partial',
    'not_fulfilled',
    'not_evaluated',
    'not_applicable'
);

CREATE TYPE review_status AS ENUM (
    'auto_accepted',
    'needs_review',
    'reviewed',
    'rejected'
);

CREATE TYPE artifact_type AS ENUM (
    'binary',
    'sbom',
    'sarif',
    'json',
    'html_report',
    'log',
    'corpus',
    'crash_report',
    'text_report',
    'firmware_archive',
    'emba_report',
    'other'
);

CREATE TYPE detection_phase AS ENUM (
    'source',
    'sbom',
    'vendoring',
    'firmware',
    'unknown'
);

CREATE TYPE source_type AS ENUM (
    'syft_sbom',
    'emba_sbom',
    'manual_manifest',
    'manual_review',
    'external',
    'other'
);

CREATE TYPE component_role AS ENUM (
    'product_dependency',
    'optional_dependency',
    'dev_dependency',
    'transitive_dependency',
    'runtime_dependency',
    'build_tool',
    'unknown'
);

CREATE TYPE platform_type AS ENUM (
    'linux_embedded',
    'bare_metal',
    'rtos',
    'firmware_like',
    'other'
);

CREATE TYPE bundle_status AS ENUM (
    'generated',
    'imported',
    'active',
    'expired',
    'rejected',
    'archived'
);

CREATE TYPE severity_level AS ENUM (
    'critical',
    'high',
    'medium',
    'low',
    'info',
    'negligible',
    'unknown'
);

COMMENT ON TYPE execution_type IS 'Clasifica el origen operativo de una ejecución: pipeline CI, reanálisis offline o prueba manual.';
COMMENT ON TYPE execution_status IS 'Estados transversales de ejecución usados por analysis_execution, tool_run y fuzzing_result.';
COMMENT ON TYPE finding_status IS 'Estado de revisión de hallazgos. finding_triage puede persistir decisiones por fingerprint.';
COMMENT ON TYPE security_control_status IS 'Estado de cumplimiento de controles de seguridad usado por auditoría manual y automática.';
COMMENT ON TYPE review_status IS 'Estado de revisión del inventario de componentes normalizado.';
COMMENT ON TYPE artifact_type IS 'Taxonomía de artefactos registrados por herramienta. El contenido JSON o textual puede conservarse como evidencia; los binarios y comprimidos permanecen fuera de BBDD.';
COMMENT ON TYPE detection_phase IS 'Fase técnica en la que se detecta una vulnerabilidad SCA.';
COMMENT ON TYPE source_type IS 'Origen de una evidencia de componente antes de la consolidación del inventario.';
COMMENT ON TYPE component_role IS 'Rol funcional de un componente dentro del producto o su proceso de build.';
COMMENT ON TYPE platform_type IS 'Familia de plataforma objetivo del proyecto analizado.';
COMMENT ON TYPE bundle_status IS 'Ciclo de vida de bundles de inteligencia de vulnerabilidades en entornos air-gap.';
COMMENT ON TYPE severity_level IS 'Severidad normalizada compartida por SAST, SCA, compliance y vulnerabilidades.';

-- ---------------------------------------------------------------------------
-- TABLAS
-- Orden respetando dependencias de FK.
-- ---------------------------------------------------------------------------

-- ============================================================
-- project
-- ============================================================
CREATE TABLE project (
    id             UUID          PRIMARY KEY DEFAULT gen_random_uuid(),
    name           VARCHAR(200)  NOT NULL,
    repo_url       TEXT,
    language       VARCHAR(80)   NOT NULL,
    platform_type  platform_type NOT NULL,
    description    TEXT,
    created_at     TIMESTAMPTZ   NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ   NOT NULL DEFAULT now()
);

COMMENT ON TABLE  project                IS 'Proyecto analizado. repo_url es genérico: admite GitHub, GitLab local, SSH, HTTP o bare Git.';
COMMENT ON COLUMN project.platform_type  IS 'Tipo de plataforma destino del producto (linux_embedded, bare_metal, rtos, etc.).';

-- ============================================================
-- vulnerability_bundle
-- ============================================================
CREATE TABLE vulnerability_bundle (
    id                  UUID          PRIMARY KEY DEFAULT gen_random_uuid(),
    bundle_name         VARCHAR(200)  NOT NULL,
    bundle_version      VARCHAR(120)  NOT NULL,
    generated_at        TIMESTAMPTZ   NOT NULL,
    imported_at         TIMESTAMPTZ,
    valid_until         TIMESTAMPTZ,
    sha256              CHAR(64)      NOT NULL,
    signature_verified  BOOLEAN       NOT NULL DEFAULT FALSE,
    status              bundle_status NOT NULL DEFAULT 'imported',
    source_host_label   VARCHAR(120)  NOT NULL,
    import_method       VARCHAR(120),
    metadata_path       TEXT,
    nvd_context_path    TEXT,
    nvd_context_sha256  CHAR(64),
    notes               TEXT,
    CONSTRAINT uq_vulnerability_bundle_identity
        UNIQUE (bundle_name, bundle_version)
);

COMMENT ON TABLE  vulnerability_bundle                  IS 'Bundle de inteligencia de vulnerabilidades importado manualmente al entorno air-gap (Grype DB, OWASP DC data).';
COMMENT ON COLUMN vulnerability_bundle.sha256           IS 'SHA-256 del fichero bundle para verificar integridad tras la transferencia física.';
COMMENT ON COLUMN vulnerability_bundle.signature_verified IS 'TRUE si el bundle fue verificado criptográficamente antes de importarlo.';
COMMENT ON COLUMN vulnerability_bundle.valid_until      IS 'Fecha a partir de la cual el bundle se considera desactualizado; no bloquea ejecuciones pero dispara advertencia en ETL.';
COMMENT ON COLUMN vulnerability_bundle.nvd_context_path IS 'Ruta absoluta al indice SQLite NVD inmutable incluido en este bundle.';
COMMENT ON COLUMN vulnerability_bundle.nvd_context_sha256 IS 'SHA-256 del indice SQLite NVD, verificado durante la importacion.';

-- ============================================================
-- analysis_execution
-- ============================================================
CREATE TABLE analysis_execution (
    id                       UUID             PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id               UUID             NOT NULL REFERENCES project(id)               ON DELETE CASCADE,
    vulnerability_bundle_id  UUID                      REFERENCES vulnerability_bundle(id)  ON DELETE SET NULL,
    execution_type           execution_type   NOT NULL,
    pipeline_id              VARCHAR(120),
    build_number             INTEGER,
    source_pipeline_id       VARCHAR(120),
    source_build_number      INTEGER,
    branch                   VARCHAR(160),
    commit_sha               VARCHAR(64),
    started_at               TIMESTAMPTZ      NOT NULL,
    finished_at              TIMESTAMPTZ,
    status                   execution_status NOT NULL,
    trigger_type             VARCHAR(80),
    notes                    TEXT
);

COMMENT ON TABLE  analysis_execution                          IS 'Ejecución de análisis completa: pipeline CI normal o reanálisis offline tras actualización de bundle. Punto de entrada de todo el grafo de resultados.';
COMMENT ON COLUMN analysis_execution.execution_type           IS 'ci_pipeline: ejecución ordinaria por cambio de código. offline_reanalysis: job activado tras importar nuevas bases de datos de vulnerabilidades.';
COMMENT ON COLUMN analysis_execution.vulnerability_bundle_id  IS 'NULL en ejecuciones CI sin bundle importado. Permite saber con qué inteligencia de vulnerabilidades se generó cada resultado.';
COMMENT ON COLUMN analysis_execution.source_pipeline_id       IS 'Pipeline CI origen de los SBOM reevaluados (solo offline_reanalysis).';
COMMENT ON COLUMN analysis_execution.source_build_number      IS 'Build CI origen de los SBOM reevaluados (solo offline_reanalysis).';
COMMENT ON COLUMN analysis_execution.commit_sha               IS 'SHA del commit analizado; identifica el estado exacto del código fuente.';

-- ============================================================
-- tool_run
-- ============================================================
CREATE TABLE tool_run (
    id               UUID             PRIMARY KEY DEFAULT gen_random_uuid(),
    execution_id     UUID             NOT NULL REFERENCES analysis_execution(id) ON DELETE CASCADE,
    tool_name        VARCHAR(120)     NOT NULL,
    tool_version     VARCHAR(120)     NOT NULL,
    started_at       TIMESTAMPTZ      NOT NULL,
    finished_at      TIMESTAMPTZ,
    exit_code        INTEGER,
    status           execution_status NOT NULL,
    config_hash      CHAR(64),
    command_summary  TEXT
);

COMMENT ON TABLE  tool_run                IS 'Hub central del modelo. Registra la ejecución concreta de una herramienta (Syft, Grype, CodeQL, Coverity, libFuzzer, EMBA, checksec…). Todos los hallazgos referencian esta tabla.';
COMMENT ON COLUMN tool_run.tool_name      IS 'Nombre de la herramienta tal como aparece en el pipeline: syft, grype, codeql, coverity, libfuzzer, emba, checksec, gitleaks, owaspdc.';
COMMENT ON COLUMN tool_run.config_hash    IS 'SHA-256 del fichero de configuración de la herramienta; permite detectar cambios entre ejecuciones.';
COMMENT ON COLUMN tool_run.command_summary IS 'Resumen del comando ejecutado (sin credenciales). Facilita la reproducción manual.';

-- ============================================================
-- artifact
-- ============================================================
CREATE TABLE artifact (
    id               UUID          PRIMARY KEY DEFAULT gen_random_uuid(),
    tool_run_id      UUID          NOT NULL REFERENCES tool_run(id) ON DELETE CASCADE,
    artifact_type    artifact_type NOT NULL,
    logical_name     VARCHAR(200)  NOT NULL,
    storage_uri      TEXT          NOT NULL,
    sha256           CHAR(64),
    size_bytes       BIGINT,
    evidence         JSONB,
    retention_policy VARCHAR(120)  NOT NULL DEFAULT 'default',
    created_at       TIMESTAMPTZ   NOT NULL DEFAULT now()
);

COMMENT ON TABLE  artifact                  IS 'Evidencias brutas relevantes generadas por una herramienta. El contenido JSON/textual se conserva en evidence; binarios y comprimidos solo mediante metadatos y URI.';
COMMENT ON COLUMN artifact.storage_uri      IS 'URI de almacenamiento: ruta local (/var/lib/jenkins/…) o referencia a Jenkins artifact storage.';
COMMENT ON COLUMN artifact.sha256           IS 'Hash de integridad del fichero. Puede ser NULL si el artefacto no pudo hashearse en el momento del registro.';
COMMENT ON COLUMN artifact.evidence         IS 'Sobre JSONB versionado con contenido JSON estructurado o texto UTF-8. Es NULL para binarios, corpus, firmware y formatos comprimidos.';
COMMENT ON COLUMN artifact.retention_policy IS 'Política de retención aplicable: default, permanent, short_term. Interpretada por el proceso de limpieza de artefactos.';

-- ============================================================
-- product_component
-- ============================================================
CREATE TABLE product_component (
    id                            UUID           PRIMARY KEY DEFAULT gen_random_uuid(),
    execution_id                  UUID           NOT NULL REFERENCES analysis_execution(id) ON DELETE CASCADE,
    name                          VARCHAR(220)   NOT NULL,
    version                       VARCHAR(120),
    purl                          TEXT,
    cpe                           TEXT,
    component_role                component_role NOT NULL DEFAULT 'unknown',
    included_in_product_build     BOOLEAN        NOT NULL DEFAULT FALSE,
    included_in_runtime_artifact  BOOLEAN        NOT NULL DEFAULT FALSE,
    confidence                    NUMERIC(5,2)   NOT NULL DEFAULT 1.00,
    manually_reviewed             BOOLEAN        NOT NULL DEFAULT FALSE,
    review_status                 review_status  NOT NULL DEFAULT 'auto_accepted',
    notes                         TEXT
);

CREATE UNIQUE INDEX uq_product_component_execution_purl
    ON product_component (execution_id, purl)
    WHERE purl IS NOT NULL;

COMMENT ON TABLE  product_component                           IS 'Inventario normalizado de componentes por ejecución. Es la conclusión del ETL sobre todas las fuentes (Syft, EMBA, manual-manifest, revisión manual). No es el SBOM bruto.';
COMMENT ON COLUMN product_component.component_role            IS 'Rol funcional del componente dentro del producto: dependencia directa, opcional, transitiva, runtime, herramienta de build o desconocido.';
COMMENT ON COLUMN product_component.included_in_product_build IS 'TRUE si el componente forma parte del build del producto. Determina junto con included_in_runtime_artifact si product_impact es aplicable.';
COMMENT ON COLUMN product_component.confidence                IS 'Confianza de la detección en el rango [0,1]. Valor 1.0 para componentes revisados manualmente.';
COMMENT ON COLUMN product_component.purl                      IS 'Package URL (PURL) normalizado. Referencia canónica para correlación de vulnerabilidades.';
COMMENT ON COLUMN product_component.cpe                       IS 'CPE 2.3 cuando el PURL no es suficiente para la correlación (p.ej. cJSON con Grype).';

-- ============================================================
-- component_source_evidence
-- ============================================================
CREATE TABLE component_source_evidence (
    id                    UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    product_component_id  UUID         NOT NULL REFERENCES product_component(id) ON DELETE CASCADE,
    source_type           source_type  NOT NULL,
    tool_run_id           UUID                  REFERENCES tool_run(id)  ON DELETE SET NULL,
    artifact_id           UUID                  REFERENCES artifact(id)  ON DELETE SET NULL,
    raw_component_ref     TEXT,
    raw_name              VARCHAR(220),
    raw_version           VARCHAR(120),
    raw_purl              TEXT,
    raw_cpe               TEXT,
    evidence_path         TEXT,
    confidence            NUMERIC(5,2) NOT NULL DEFAULT 1.00
);

COMMENT ON TABLE  component_source_evidence             IS 'Evidencia que justifica la existencia de un product_component. Preserva datos brutos de cada fuente (Syft SBOM, EMBA SBOM, manual-manifest, revisión manual) sin fusionarlos con el dato normalizado. Permite auditar la procedencia.';
COMMENT ON COLUMN component_source_evidence.source_type IS 'Origen de la evidencia: syft_sbom, emba_sbom, manual_manifest, manual_review, etc.';
COMMENT ON COLUMN component_source_evidence.tool_run_id IS 'NULL si la evidencia proviene de revisión manual o manifiesto sin tool_run asociado.';
COMMENT ON COLUMN component_source_evidence.artifact_id IS 'Artefacto (SBOM, manifiesto) del que se extrajo esta evidencia. NULL si la fuente es manual.';
COMMENT ON COLUMN component_source_evidence.raw_purl    IS 'PURL tal como apareció en la fuente, antes de normalización.';

-- ============================================================
-- manual_component
-- ============================================================
CREATE TABLE manual_component (
    id                            UUID           PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id                    UUID           NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    name                          VARCHAR(220)   NOT NULL,
    version                       VARCHAR(120),
    purl                          TEXT,
    cpe                           TEXT,
    identity_hash                 CHAR(64)       NOT NULL,
    component_role                component_role NOT NULL DEFAULT 'product_dependency',
    included_in_product_build     BOOLEAN        NOT NULL DEFAULT TRUE,
    included_in_runtime_artifact  BOOLEAN        NOT NULL DEFAULT TRUE,
    notes                         TEXT,
    enabled                       BOOLEAN        NOT NULL DEFAULT TRUE,
    created_by                    VARCHAR(160),
    created_at                    TIMESTAMPTZ    NOT NULL DEFAULT now(),
    updated_at                    TIMESTAMPTZ    NOT NULL DEFAULT now(),

    CONSTRAINT uq_manual_component_project_identity_hash
        UNIQUE (project_id, identity_hash)
);

COMMENT ON TABLE manual_component IS 'Catálogo manual persistente de componentes curados por proyecto. Se exporta como manual-manifest CycloneDX para alimentar Grype en CI y monitorización continua.';
COMMENT ON COLUMN manual_component.identity_hash IS 'SHA-256 de la identidad normalizada del componente manual: purl, cpe o name@version. Evita duplicados aunque haya campos NULL.';
COMMENT ON COLUMN manual_component.enabled IS 'Si es false, el componente permanece en el catálogo pero no se exporta al manual-manifest.';
COMMENT ON COLUMN manual_component.notes   IS 'Justificación humana: evidencia de vendoring, dependencia enlazada estáticamente, documentación del proveedor, etc.';

-- ============================================================
-- security_control_manual_assessment
-- ============================================================
CREATE TABLE security_control_manual_assessment (
    id                UUID                    PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id        UUID                    NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    catalog_version   VARCHAR(40)             NOT NULL,
    control_id        VARCHAR(40)             NOT NULL,
    status            security_control_status NOT NULL DEFAULT 'not_evaluated',
    reviewer_comment  TEXT,
    reviewed_by       VARCHAR(160),
    reviewed_at       TIMESTAMPTZ             NOT NULL DEFAULT now(),
    created_at        TIMESTAMPTZ             NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ             NOT NULL DEFAULT now(),

    CONSTRAINT uq_security_control_manual_assessment
        UNIQUE (project_id, catalog_version, control_id)
);

COMMENT ON TABLE security_control_manual_assessment IS 'Evaluación persistente, por proyecto, de controles de seguridad manuales. No almacena estados derivados de controles automáticos para evitar stale data.';
COMMENT ON COLUMN security_control_manual_assessment.catalog_version IS 'Versión del catálogo de controles contra la que se realizó la evaluación manual.';
COMMENT ON COLUMN security_control_manual_assessment.control_id IS 'Identificador estable del control manual del catálogo, por ejemplo CTL-GOV-01.';
COMMENT ON COLUMN security_control_manual_assessment.status IS 'Estado asignado por el auditor: fulfilled, partial, not_fulfilled, not_evaluated o not_applicable.';

-- ============================================================
-- vulnerability
-- ============================================================
CREATE TABLE vulnerability (
    id               UUID           PRIMARY KEY DEFAULT gen_random_uuid(),
    vulnerability_id VARCHAR(100)   NOT NULL,
    source           VARCHAR(80)    NOT NULL,
    description      TEXT,
    base_severity    severity_level NOT NULL DEFAULT 'unknown',
    cvss_score       NUMERIC(3,1),
    cvss_vector      TEXT,
    epss_score       NUMERIC(7,5),
    epss_percentile  NUMERIC(7,5),
    cwe_ids          TEXT,
    data_source_url  TEXT,
    reference_urls   JSONB,
    risk_score       NUMERIC(10,5),

    CONSTRAINT uq_vulnerability UNIQUE (source, vulnerability_id)
);

COMMENT ON TABLE  vulnerability                  IS 'Catálogo global de vulnerabilidades normalizadas. Actúa como lookup table compartida entre ejecuciones. La restricción UNIQUE(source, vulnerability_id) evita duplicados de la misma CVE.';
COMMENT ON COLUMN vulnerability.vulnerability_id IS 'Identificador externo: CVE-YYYY-NNNNN, GHSA-xxx-yyy-zzz, OSV-YYYY-NNNNN, etc.';
COMMENT ON COLUMN vulnerability.source           IS 'Fuente de la vulnerabilidad: nvd, github, osv, grype-internal, etc.';
COMMENT ON COLUMN vulnerability.cvss_vector      IS 'Vector CVSS canonico proporcionado por la herramienta/feed, por ejemplo CVSS:3.1/AV:N/AC:L/...';
COMMENT ON COLUMN vulnerability.epss_score       IS 'EPSS: Exploit Prediction Scoring System. Probabilidad de explotación en los próximos 30 días [0,1].';
COMMENT ON COLUMN vulnerability.cwe_ids          IS 'Lista de CWE separada por comas (p.ej. CWE-79,CWE-89). TEXT por simplicidad; puede normalizarse en tabla auxiliar si se requieren consultas por CWE.';
COMMENT ON COLUMN vulnerability.epss_percentile  IS 'Percentil EPSS [0,1]. Posición relativa de la probabilidad de explotación frente al resto de vulnerabilidades.';
COMMENT ON COLUMN vulnerability.data_source_url  IS 'URL canonica de la fuente que describe la vulnerabilidad cuando la herramienta la proporciona.';
COMMENT ON COLUMN vulnerability.reference_urls   IS 'Lista JSON de URLs de referencia publicadas por la herramienta o feed de vulnerabilidades.';
COMMENT ON COLUMN vulnerability.risk_score       IS 'Puntuacion de priorizacion proporcionada por la herramienta/feed, por ejemplo risk de Grype. No equivale a CVSS ni EPSS.';

-- ============================================================
-- sca_finding
-- ============================================================
CREATE TABLE sca_finding (
    id                    UUID            PRIMARY KEY DEFAULT gen_random_uuid(),
    tool_run_id           UUID            NOT NULL REFERENCES tool_run(id)                ON DELETE CASCADE,
    product_component_id  UUID            NOT NULL REFERENCES product_component(id)       ON DELETE CASCADE,
    vulnerability_id      UUID            NOT NULL REFERENCES vulnerability(id)           ON DELETE CASCADE,
    source_evidence_id    UUID                     REFERENCES component_source_evidence(id) ON DELETE SET NULL,
    match_type            VARCHAR(120)    NOT NULL,
    reported_severity     severity_level  NOT NULL,
    detection_phase       detection_phase NOT NULL,
    product_impact        BOOLEAN         NOT NULL DEFAULT FALSE,
    fix_available         BOOLEAN         NOT NULL DEFAULT FALSE,
    fix_versions          TEXT,
    fingerprint           CHAR(64),
    fingerprint_algorithm VARCHAR(120),
    status                finding_status  NOT NULL DEFAULT 'new',
    scanner_evidence      JSONB
);

COMMENT ON TABLE  sca_finding                   IS 'Hallazgo SCA: componente del inventario afectado por una vulnerabilidad, detectado por Grype u OWASP DC. La ejecución y el bundle se derivan transitivamente vía tool_run → analysis_execution.';
COMMENT ON COLUMN sca_finding.product_impact    IS 'TRUE si el componente afectado forma parte del build o del artefacto runtime del producto.';
COMMENT ON COLUMN sca_finding.reported_severity IS 'Severidad reportada por la herramienta; puede diferir de vulnerability.base_severity por la versión de la BD usada.';
COMMENT ON COLUMN sca_finding.match_type        IS 'Tipo de coincidencia de la herramienta: exact, cpe, purl, etc.';
COMMENT ON COLUMN sca_finding.fix_versions      IS 'Versiones que corrigen la vulnerabilidad, tal como las reporta la herramienta. Texto libre separado por comas.';
COMMENT ON COLUMN sca_finding.fingerprint       IS 'Identidad estable del hallazgo SCA entre ejecuciones. Se calcula con vulnerabilidad, componente normalizado, fase y tipo de coincidencia.';
COMMENT ON COLUMN sca_finding.fingerprint_algorithm IS 'Algoritmo usado para calcular el fingerprint SCA.';
COMMENT ON COLUMN sca_finding.scanner_evidence IS 'Evidencia estructurada y acotada de todas las coincidencias reportadas por el escáner; conserva constraints, CPE y estrategia de búsqueda sin derivar un veredicto.';

-- ============================================================
-- sast_finding
-- ============================================================
CREATE TABLE sast_finding (
    id                UUID           PRIMARY KEY DEFAULT gen_random_uuid(),
    tool_run_id       UUID           NOT NULL REFERENCES tool_run(id) ON DELETE CASCADE,
    rule_id           VARCHAR(200)   NOT NULL,
    rule_name         VARCHAR(200)   NOT NULL,
    message           TEXT           NOT NULL,
    severity          severity_level NOT NULL,
    security_severity NUMERIC(3,1),
    precision         VARCHAR(80),
    category          VARCHAR(120),
    cwe_ids           TEXT,
    fingerprint       CHAR(64),
    fingerprint_algorithm VARCHAR(120),
    status            finding_status NOT NULL DEFAULT 'new'
);

COMMENT ON TABLE  sast_finding                  IS 'Hallazgo de análisis estático (CodeQL, Coverity SAST). Cada hallazgo tiene al menos una ubicación en sast_finding_location.';
COMMENT ON COLUMN sast_finding.rule_id          IS 'Identificador de la regla en la herramienta: p.ej. cpp/use-after-free en CodeQL.';
COMMENT ON COLUMN sast_finding.security_severity IS 'Score de seguridad específico del hallazgo (0-10), cuando la herramienta lo proporciona (SARIF securitySeverity).';
COMMENT ON COLUMN sast_finding.precision        IS 'Precisión declarada por la herramienta: high, medium, low, very-high.';
COMMENT ON COLUMN sast_finding.fingerprint      IS 'Identidad estable del hallazgo entre ejecuciones. finding_triage puede sobreescribir el estado base por project_id, finding_type y fingerprint.';

-- ============================================================
-- sast_finding_location
-- ============================================================
CREATE TABLE sast_finding_location (
    id             UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id     UUID         NOT NULL REFERENCES sast_finding(id) ON DELETE CASCADE,
    file_path      TEXT         NOT NULL,
    start_line     INTEGER      NOT NULL,
    end_line       INTEGER,
    start_column   INTEGER,
    end_column     INTEGER,
    function_name  VARCHAR(200),
    message        TEXT
);

-- ai_recommendation
-- Recomendacion revisable generada por un modelo local. El codigo fuente no se
-- persiste: source_sha256 permite verificar el contexto volatil recuperado.
CREATE TABLE ai_recommendation (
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

COMMENT ON TABLE ai_recommendation IS 'Salida revisable de IA local vinculada a un hallazgo SAST y al hash del fragmento de codigo utilizado.';

-- ai_triage_assessment
-- Propuesta de clasificacion asistida. No modifica finding_triage ni representa
-- una decision final del analista.
CREATE TABLE ai_triage_assessment (
    id                  UUID PRIMARY KEY,
    project_id          UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    fingerprint         CHAR(64) NOT NULL,
    sca_finding_id      UUID REFERENCES sca_finding(id) ON DELETE SET NULL,
    vulnerability_bundle_id UUID REFERENCES vulnerability_bundle(id) ON DELETE SET NULL,
    model_name          VARCHAR(200) NOT NULL,
    prompt_version      VARCHAR(80) NOT NULL,
    context_sha256      CHAR(64) NOT NULL,
    context_snapshot    JSONB NOT NULL,
    assessment          JSONB NOT NULL,
    input_tokens        INTEGER,
    output_tokens       INTEGER,
    total_duration_ms   BIGINT,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_ai_triage_assessment_context
        UNIQUE (project_id, fingerprint, context_sha256, model_name, prompt_version)
);

COMMENT ON TABLE ai_triage_assessment IS 'Historial append-only de propuestas de triaje IA para SCA. Cada evaluacion queda ligada al contexto, bundle, modelo y prompt usados; la decision final permanece en finding_triage.';

COMMENT ON TABLE  sast_finding_location IS 'Ubicación o traza de un hallazgo SAST. Un hallazgo puede tener múltiples filas: ubicación principal, trazas de flujo de datos, pares source/sink o eventos de Coverity/SARIF.';

-- ============================================================
-- finding_triage
-- ============================================================
CREATE TABLE finding_triage (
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

COMMENT ON TABLE finding_triage IS 'Decisión persistente de triage por proyecto, tipo de hallazgo y fingerprint. Aplica a futuras ejecuciones donde reaparezca el mismo fingerprint.';

-- ============================================================
-- compliance_finding
-- ============================================================
CREATE TABLE compliance_finding (
    id           UUID           PRIMARY KEY DEFAULT gen_random_uuid(),
    tool_run_id  UUID           NOT NULL REFERENCES tool_run(id) ON DELETE CASCADE,
    standard     VARCHAR(120)   NOT NULL,
    rule_id      VARCHAR(160)   NOT NULL,
    rule_name    VARCHAR(220)   NOT NULL,
    message      TEXT           NOT NULL,
    severity     severity_level NOT NULL,
    file_path    TEXT           NOT NULL,
    start_line   INTEGER        NOT NULL,
    status       finding_status NOT NULL DEFAULT 'new'
);

COMMENT ON TABLE  compliance_finding          IS 'Hallazgo de cumplimiento normativo detectado por Coverity: SEI CERT C, MISRA C 2012 u otros estándares de codificación segura.';
COMMENT ON COLUMN compliance_finding.standard IS 'Estándar aplicado: CERT_C, MISRA_C_2012, AUTOSAR_CPP, etc.';
COMMENT ON COLUMN compliance_finding.rule_id  IS 'Identificador de la regla dentro del estándar: p.ej. MEM30-C, MISRA-C:2012-Rule-15.5.';

-- ============================================================
-- secret_finding
-- ============================================================
CREATE TABLE secret_finding (
    id               UUID           PRIMARY KEY DEFAULT gen_random_uuid(),
    tool_run_id      UUID           NOT NULL REFERENCES tool_run(id) ON DELETE CASCADE,
    detector         VARCHAR(120)   NOT NULL,
    rule_id          VARCHAR(200)   NOT NULL,
    description      TEXT,
    file_path        TEXT           NOT NULL,
    start_line       INTEGER        NOT NULL,
    end_line         INTEGER,
    fingerprint      CHAR(64),
    fingerprint_algorithm VARCHAR(120),
    status           finding_status NOT NULL DEFAULT 'new'
);

COMMENT ON TABLE  secret_finding                 IS 'Secreto detectado por Gitleaks u otra herramienta de escaneo. No se almacena el valor del secreto ni su hash para no perpetuar la exposición.';
COMMENT ON COLUMN secret_finding.detector        IS 'Nombre del detector activado: generic-api-key, private-key, jwt, aws-access-token, etc.';
COMMENT ON COLUMN secret_finding.fingerprint     IS 'Identidad estable del hallazgo de secreto entre ejecuciones. Se calcula desde el fingerprint nativo de Gitleaks normalizado o desde regla, ruta y línea.';
COMMENT ON COLUMN secret_finding.fingerprint_algorithm IS 'Algoritmo usado para calcular el fingerprint del secreto.';

-- ============================================================
-- fuzzing_result
-- ============================================================
CREATE TABLE fuzzing_result (
    id                      UUID             PRIMARY KEY DEFAULT gen_random_uuid(),
    tool_run_id             UUID             NOT NULL REFERENCES tool_run(id) ON DELETE CASCADE,
    harness_name            VARCHAR(200)     NOT NULL,
    corpus_count            INTEGER          NOT NULL DEFAULT 0,
    persistent_corpus_used  BOOLEAN          NOT NULL DEFAULT FALSE,
    persistent_synced       BOOLEAN          NOT NULL DEFAULT FALSE,
    execs_total             BIGINT           NOT NULL DEFAULT 0,
    execs_per_sec           NUMERIC(12,2),
    coverage_units          INTEGER,
    peak_rss_mb             INTEGER,
    status                  execution_status NOT NULL
);

COMMENT ON TABLE  fuzzing_result                       IS 'Resumen de una campaña libFuzzer para un harness concreto. El número de crashes se obtiene como COUNT(*) sobre fuzzing_crash; no se desnormaliza para evitar inconsistencias.';
COMMENT ON COLUMN fuzzing_result.harness_name          IS 'Nombre del harness ejecutado: p.ej. fuzz_mqtt_parse, fuzz_tls_connect.';
COMMENT ON COLUMN fuzzing_result.corpus_count          IS 'Número de entradas del corpus al inicio de la campaña.';
COMMENT ON COLUMN fuzzing_result.persistent_corpus_used IS 'TRUE si se fusionó corpus persistente externo antes de ejecutar.';
COMMENT ON COLUMN fuzzing_result.persistent_synced     IS 'TRUE si las entradas nuevas se sincronizaron al corpus persistente externo al terminar.';
COMMENT ON COLUMN fuzzing_result.coverage_units        IS 'Unidades de cobertura al final de la campaña (bloques, ramas o aristas según el modo de instrumentación).';

-- ============================================================
-- fuzzing_crash
-- ============================================================
CREATE TABLE fuzzing_crash (
    id                 UUID           PRIMARY KEY DEFAULT gen_random_uuid(),
    fuzzing_result_id  UUID           NOT NULL REFERENCES fuzzing_result(id) ON DELETE CASCADE,
    crash_artifact_id  UUID                    REFERENCES artifact(id)       ON DELETE SET NULL,
    signal             VARCHAR(80),
    sanitizer          VARCHAR(120),
    crash_type         VARCHAR(160)   NOT NULL,
    stacktrace_hash    CHAR(64),
    status             finding_status NOT NULL DEFAULT 'new'
);

COMMENT ON TABLE  fuzzing_crash                  IS 'Crash individual detectado durante una campaña de fuzzing.';
COMMENT ON COLUMN fuzzing_crash.crash_artifact_id IS 'Reproducer (fichero input que causó el crash) almacenado como Artifact. Nullable: puede estar ausente si el pipeline falló antes del archivado.';
COMMENT ON COLUMN fuzzing_crash.signal            IS 'Señal POSIX recibida: SIGSEGV, SIGABRT, SIGBUS, etc.';
COMMENT ON COLUMN fuzzing_crash.sanitizer         IS 'Sanitizer que detectó el error: AddressSanitizer, UndefinedBehaviorSanitizer, MemorySanitizer, etc.';
COMMENT ON COLUMN fuzzing_crash.stacktrace_hash   IS 'Hash SHA-256 del stacktrace normalizado. Permite deduplicar crashes con la misma causa raíz.';

-- ============================================================
-- firmware_analysis_result
-- ============================================================
CREATE TABLE firmware_analysis_result (
    id                    UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tool_run_id           UUID         NOT NULL REFERENCES tool_run(id)   ON DELETE CASCADE,
    firmware_artifact_id  UUID         NOT NULL REFERENCES artifact(id)   ON DELETE RESTRICT,
    target_type           VARCHAR(80)  NOT NULL,
    modules_executed      INTEGER,
    findings_count        INTEGER,
    cve_binary_tool_used  BOOLEAN      NOT NULL DEFAULT FALSE,
    sbom_generated        BOOLEAN      NOT NULL DEFAULT FALSE
);

COMMENT ON TABLE  firmware_analysis_result                   IS 'Resumen de análisis EMBA sobre el rootfs/firmware. status se deriva de tool_run y la duración se calcula con finished_at - started_at. findings_count es un resumen de conveniencia; el detalle está en los sca_finding con detection_phase=firmware.';
COMMENT ON COLUMN firmware_analysis_result.target_type       IS 'Tipo de objetivo analizado: rootfs_tar, elf_binary, firmware_image, etc.';
COMMENT ON COLUMN firmware_analysis_result.modules_executed  IS 'Número de módulos EMBA ejecutados en el análisis.';
COMMENT ON COLUMN firmware_analysis_result.cve_binary_tool_used IS 'TRUE si EMBA invocó cve-binary-tool durante el análisis.';
COMMENT ON COLUMN firmware_analysis_result.firmware_artifact_id IS 'ON DELETE RESTRICT: no se puede borrar el artefacto firmware si tiene análisis asociados.';

-- ============================================================
-- hardening_result
-- ============================================================
CREATE TABLE hardening_result (
    id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    tool_run_id     UUID         NOT NULL REFERENCES tool_run(id)  ON DELETE CASCADE,
    artifact_id     UUID         NOT NULL REFERENCES artifact(id)  ON DELETE RESTRICT,
    binary_path     TEXT         NOT NULL,
    arch            VARCHAR(80)  NOT NULL,
    nx              BOOLEAN      NOT NULL,
    pie             BOOLEAN      NOT NULL,
    relro           VARCHAR(80)  NOT NULL,
    canary          BOOLEAN      NOT NULL,
    fortify_source  BOOLEAN      NOT NULL,
    stripped        BOOLEAN      NOT NULL,
    passed          BOOLEAN      NOT NULL
);

COMMENT ON TABLE  hardening_result             IS 'Resultado de checksec sobre un binario ELF compilado. passed=TRUE indica que todas las protecciones requeridas por la política del proyecto están activas.';
COMMENT ON COLUMN hardening_result.nx          IS 'NX/DEP: páginas de datos no ejecutables (W^X).';
COMMENT ON COLUMN hardening_result.pie         IS 'PIE: ejecutable independiente de posición (necesario para ASLR).';
COMMENT ON COLUMN hardening_result.relro       IS 'RELRO: full, partial o none. full es el nivel mínimo requerido en la política del proyecto.';
COMMENT ON COLUMN hardening_result.canary      IS 'Stack canary: protección contra desbordamiento de pila.';
COMMENT ON COLUMN hardening_result.fortify_source IS 'FORTIFY_SOURCE: sustitución de funciones libc peligrosas por versiones con comprobación de límites.';
COMMENT ON COLUMN hardening_result.passed      IS 'TRUE si el binario supera la política de hardening definida para el proyecto.';

-- ---------------------------------------------------------------------------
-- ÍNDICES
-- Cubren los patrones de consulta más frecuentes del dashboard y el ETL.
-- Los índices por fingerprint soportan triage histórico y correlación entre ejecuciones.
-- Los índices por execution_id/tool_run_id evitan escaneos completos en vistas de detalle.
-- ---------------------------------------------------------------------------

-- analysis_execution
CREATE INDEX idx_ae_project  ON analysis_execution (project_id);
CREATE INDEX idx_ae_bundle   ON analysis_execution (vulnerability_bundle_id);
CREATE INDEX idx_ae_status   ON analysis_execution (status);
CREATE INDEX idx_ae_type     ON analysis_execution (execution_type);

-- tool_run
CREATE INDEX idx_tr_execution ON tool_run (execution_id);
CREATE INDEX idx_tr_tool      ON tool_run (tool_name);
CREATE INDEX idx_tr_status    ON tool_run (status);

-- artifact
CREATE INDEX idx_art_tool_run ON artifact (tool_run_id);
CREATE INDEX idx_art_type     ON artifact (artifact_type);
CREATE INDEX idx_art_sha256   ON artifact (sha256);

-- product_component
CREATE INDEX idx_pc_execution ON product_component (execution_id);
CREATE INDEX idx_pc_purl      ON product_component (purl);
CREATE INDEX idx_pc_cpe       ON product_component (cpe);
CREATE INDEX idx_pc_execution_name_version ON product_component (execution_id, name, version);
CREATE INDEX idx_pc_role      ON product_component (component_role);

-- component_source_evidence
CREATE INDEX idx_cse_component ON component_source_evidence (product_component_id);
CREATE INDEX idx_cse_tool_run  ON component_source_evidence (tool_run_id);

-- vulnerability
CREATE INDEX idx_vuln_vid      ON vulnerability (vulnerability_id);
CREATE INDEX idx_vuln_source   ON vulnerability (source);
CREATE INDEX idx_vuln_severity ON vulnerability (base_severity);

-- sca_finding
CREATE INDEX idx_scaf_tool_run  ON sca_finding (tool_run_id);
CREATE INDEX idx_scaf_component ON sca_finding (product_component_id);
CREATE INDEX idx_scaf_vuln      ON sca_finding (vulnerability_id);
CREATE INDEX idx_scaf_impact    ON sca_finding (product_impact);
CREATE INDEX idx_scaf_status    ON sca_finding (status);
CREATE INDEX idx_scaf_fingerprint ON sca_finding (fingerprint);

-- sast_finding
CREATE INDEX idx_sastf_tool_run ON sast_finding (tool_run_id);
CREATE INDEX idx_sastf_rule     ON sast_finding (rule_id);
CREATE INDEX idx_sastf_status   ON sast_finding (status);
CREATE INDEX idx_sastf_fingerprint ON sast_finding (fingerprint);

-- sast_finding_location
CREATE INDEX idx_sastfl_finding ON sast_finding_location (finding_id);

-- ai_recommendation
CREATE INDEX idx_ai_recommendation_finding_created
    ON ai_recommendation (finding_id, created_at DESC);

-- ai_triage_assessment
CREATE INDEX idx_ai_triage_sca_finding_created
    ON ai_triage_assessment (sca_finding_id, created_at DESC);

-- finding_triage
CREATE INDEX idx_finding_triage_identity ON finding_triage (project_id, finding_type, fingerprint);

-- security_control_manual_assessment
CREATE INDEX idx_scma_project_catalog ON security_control_manual_assessment (project_id, catalog_version);

-- compliance_finding
CREATE INDEX idx_cf_tool_run  ON compliance_finding (tool_run_id);
CREATE INDEX idx_cf_standard  ON compliance_finding (standard);
CREATE INDEX idx_cf_status    ON compliance_finding (status);

-- secret_finding
CREATE INDEX idx_sf_tool_run ON secret_finding (tool_run_id);
CREATE INDEX idx_sf_status   ON secret_finding (status);
CREATE INDEX idx_sf_fingerprint ON secret_finding (fingerprint);

-- fuzzing_result
CREATE INDEX idx_fr_tool_run ON fuzzing_result (tool_run_id);

-- fuzzing_crash
CREATE INDEX idx_fc_result ON fuzzing_crash (fuzzing_result_id);
CREATE INDEX idx_fc_status ON fuzzing_crash (status);

-- firmware_analysis_result
CREATE INDEX idx_far_tool_run ON firmware_analysis_result (tool_run_id);

-- hardening_result
CREATE INDEX idx_hr_tool_run ON hardening_result (tool_run_id);
