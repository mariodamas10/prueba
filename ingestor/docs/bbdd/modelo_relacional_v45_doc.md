# Modelo Relacional v4.5 — Plataforma DevSecOps escalable

## 1. Visión general

El modelo persiste los resultados de un pipeline DevSecOps orientado a software embebido C/C++. Su función es almacenar, de forma normalizada y trazable, toda la información generada por las distintas herramientas de análisis (SAST, SCA, fuzzing, análisis de firmware, hardening, detección de secretos y compliance) para que pueda ser consultada por un dashboard, un ETL o una API REST.

El motor de base de datos elegido es **PostgreSQL 14+**. La decisión se basa en tres criterios: soporte nativo de UUID, tipos enumerados (`ENUM`) y operadores `JSONB` para datos semiestructurados opcionales; integridad referencial completa mediante restricciones `FOREIGN KEY`; y capacidad de consultas analíticas complejas necesarias para el dashboard.

El modelo NO almacena artefactos pesados (ficheros SARIF, SBOM, informes HTML de EMBA, rootfs, corpus, crash reproducers). Estos permanecen en disco o en el almacenamiento de Jenkins y se referencian mediante `artifact.storage_uri`. La base de datos almacena únicamente metadatos, resultados normalizados y hashes de integridad.

---

## 2. Principios de diseño

**Un único punto de entrada por ejecución.** Toda la información de una ejecución de análisis parte de `analysis_execution`. A partir de ella se obtienen las ejecuciones de herramientas (`tool_run`), los artefactos generados (`artifact`), el inventario de componentes (`product_component`) y, transitivamente, todos los hallazgos.

**`tool_run` como hub central.** La gran mayoría de hallazgos (SCA, SAST, compliance, secretos, fuzzing, firmware, hardening) referencian directamente `tool_run`. Esto permite saber con qué herramienta, versión y configuración se generó cada resultado. La ejecución, el proyecto y el bundle de vulnerabilidades se obtienen transitivamente vía `tool_run → analysis_execution`.

**Sin duplicación de campos disponibles en `tool_run`.** `status` y `exit_code` están en `tool_run` y no se repiten en las tablas de resultado. La duración se calcula cuando sea necesaria a partir de `started_at` y `finished_at`.

**Inventario normalizado vs. datos brutos.** `product_component` es la conclusión del ETL: el componente normalizado tal como se usará en el dashboard. `component_source_evidence` preserva los datos brutos de cada fuente (PURL crudo, CPE crudo, ruta en el SBOM original) sin fusionarlos, permitiendo auditar la procedencia y detectar discrepancias entre fuentes.

**Campos derivados eliminados.** `fuzzing_result.crashes_count` se obtiene como `COUNT(*) FROM fuzzing_crash WHERE fuzzing_result_id = ?` y no se almacena para evitar inconsistencias entre el contador y los registros reales.

**Trazabilidad del bundle air-gap.** En un entorno air-gap sin acceso a Internet, las bases de datos de vulnerabilidades se importan manualmente. `vulnerability_bundle` registra qué bundle inmutable estaba activo en cada ejecución, incluyendo el índice de contexto NVD verificado, permitiendo reproducir el análisis con la misma inteligencia.

**Triaje IA exclusivo de SCA.** `ai_triage_assessment` mantiene un historial append-only por proyecto, fingerprint, contexto, modelo y versión de prompt. El contexto conserva la evidencia de Grype y las configuraciones NVD recuperadas sin convertirlas en un veredicto automático. La decisión humana permanece en `finding_triage`.

---

## 3. Enumeraciones

| Tipo | Valores | Uso |
|---|---|---|
| `execution_type` | `ci_pipeline`, `offline_reanalysis`, `manual_probe` | Diferencia ejecuciones CI de reanálisis offline |
| `execution_status` | `queued`, `running`, `success`, `failed`, `unstable`, `skipped`, `canceled`, `timeout` | Estado de `analysis_execution`, `tool_run`, `fuzzing_result` |
| `finding_status` | `new`, `unreviewed`, `confirmed`, `false_positive`, `accepted_risk`, `fixed` | Ciclo de vida de cualquier hallazgo. `fixed` agrupa hallazgos corregidos, mitigados o no observados en ejecuciones posteriores |
| `security_control_status` | `fulfilled`, `partial`, `not_fulfilled`, `not_evaluated`, `not_applicable` | Estado persistible de controles manuales y estado calculado de controles automáticos/semiautomáticos |
| `review_status` | `auto_accepted`, `needs_review`, `reviewed`, `rejected` | Estado de revisión de `product_component` |
| `artifact_type` | `binary`, `sbom`, `sarif`, `json`, `html_report`, `log`, `corpus`, `crash_report`, `text_report`, `firmware_archive`, `emba_report`, `other` | Tipo de evidencia bruta |
| `detection_phase` | `source`, `sbom`, `vendoring`, `firmware`, `unknown` | Fase del pipeline en que se detectó un hallazgo SCA |
| `source_type` | `syft_sbom`, `emba_sbom`, `manual_manifest`, `manual_review`, `external`, `other` | Origen de una evidencia de componente |
| `component_role` | `product_dependency`, `optional_dependency`, `dev_dependency`, `transitive_dependency`, `runtime_dependency`, `build_tool`, `unknown` | Rol del componente en el producto |
| `platform_type` | `linux_embedded`, `bare_metal`, `rtos`, `firmware_like`, `other` | Plataforma destino del proyecto |
| `bundle_status` | `generated`, `imported`, `active`, `expired`, `rejected`, `archived` | Estado del bundle de vulnerabilidades |
| `severity_level` | `critical`, `high`, `medium`, `low`, `info`, `negligible`, `unknown` | Severidad de vulnerabilidades y hallazgos |

---

## 4. Entidades

### 4.1 `project`

Representa un proyecto de software analizado. Es la raíz del grafo de datos: todo parte de un proyecto.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria generada automáticamente |
| `name` | VARCHAR(200) | No | Nombre descriptivo del proyecto |
| `repo_url` | TEXT | Sí | URL del repositorio. Admite GitHub, GitLab local, SSH, HTTP y bare Git |
| `language` | VARCHAR(80) | No | Lenguaje principal: `c`, `cpp`, `c_cpp`, etc. |
| `platform_type` | platform_type | No | Plataforma destino del producto |
| `description` | TEXT | Sí | Descripción libre del proyecto |
| `created_at` | TIMESTAMPTZ | No | Fecha de creación del registro |
| `updated_at` | TIMESTAMPTZ | No | Última actualización del registro |

---

### 4.2 `vulnerability_bundle`

Registra el paquete de inteligencia de vulnerabilidades importado manualmente al servidor air-gap. Permite auditar con qué versión de las bases de datos (Grype DB, OWASP DC data) se analizó cada ejecución.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `bundle_name` | VARCHAR(200) | No | Nombre descriptivo del bundle (p.ej. `grype-db-2024-11-15`) |
| `bundle_version` | VARCHAR(120) | No | Versión o fecha del bundle |
| `generated_at` | TIMESTAMPTZ | No | Momento en que se generó el bundle en el equipo externo |
| `imported_at` | TIMESTAMPTZ | Sí | Momento en que se importó al servidor air-gap |
| `valid_until` | TIMESTAMPTZ | Sí | Caducidad estimada del bundle |
| `sha256` | CHAR(64) | No | Hash SHA-256 para verificar integridad tras la transferencia física |
| `signature_verified` | BOOLEAN | No | TRUE si el bundle fue verificado criptográficamente |
| `status` | bundle_status | No | Estado del ciclo de vida del bundle |
| `source_host_label` | VARCHAR(120) | No | Etiqueta del equipo externo donde se generó el bundle |
| `import_method` | VARCHAR(120) | Sí | Método de importación: `usb`, `sftp`, `manual_copy`, etc. |
| `metadata_path` | TEXT | Sí | Ruta al fichero de metadatos del bundle en el servidor |
| `nvd_context_path` | TEXT | Sí | Ruta al índice SQLite NVD inmutable incluido en el bundle |
| `nvd_context_sha256` | CHAR(64) | Sí | SHA-256 del índice NVD verificado al importar |
| `notes` | TEXT | Sí | Notas adicionales sobre el bundle |

---

### 4.3 `analysis_execution`

Representa una ejecución completa del pipeline de análisis. Puede ser una ejecución CI normal (disparada por un commit) o un reanálisis offline (disparado tras importar un nuevo bundle de vulnerabilidades). Es el segundo nivel del grafo después de `project`.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `project_id` | UUID FK | No | Proyecto al que pertenece esta ejecución |
| `vulnerability_bundle_id` | UUID FK | Sí | Bundle activo durante la ejecución. NULL en ejecuciones CI sin bundle importado |
| `execution_type` | execution_type | No | `ci_pipeline` o `offline_reanalysis` |
| `pipeline_id` | VARCHAR(120) | Sí | Identificador del pipeline en Jenkins |
| `build_number` | INTEGER | Sí | Número de build de Jenkins |
| `source_pipeline_id` | VARCHAR(120) | Sí | Pipeline CI origen de los SBOM reevaluados (solo offline_reanalysis) |
| `source_build_number` | INTEGER | Sí | Build CI origen de los SBOM reevaluados (solo offline_reanalysis) |
| `branch` | VARCHAR(160) | Sí | Rama del repositorio analizada |
| `commit_sha` | VARCHAR(64) | Sí | SHA del commit analizado |
| `started_at` | TIMESTAMPTZ | No | Inicio de la ejecución |
| `finished_at` | TIMESTAMPTZ | Sí | Fin de la ejecución. NULL si está en curso |
| `status` | execution_status | No | Estado global de la ejecución |
| `trigger_type` | VARCHAR(80) | Sí | Tipo de disparador: `push`, `schedule`, `manual`, `bundle_import` |
| `notes` | TEXT | Sí | Notas libres sobre la ejecución |

---

### 4.4 `tool_run`

Hub central del modelo. Registra la ejecución concreta de una herramienta de análisis dentro de una `analysis_execution`. Todos los hallazgos y resultados referencian esta tabla. Almacena la información de trazabilidad operativa que no necesita repetirse en las tablas de resultado: timestamps, exit code, estado y configuración.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `execution_id` | UUID FK | No | Ejecución de análisis a la que pertenece |
| `tool_name` | VARCHAR(120) | No | Nombre de la herramienta: `syft`, `grype`, `codeql`, `coverity`, `libfuzzer`, `emba`, `checksec`, `gitleaks`, `owaspdc` |
| `tool_version` | VARCHAR(120) | No | Versión exacta de la herramienta |
| `started_at` | TIMESTAMPTZ | No | Inicio de la ejecución de la herramienta |
| `finished_at` | TIMESTAMPTZ | Sí | Fin de la ejecución |
| `exit_code` | INTEGER | Sí | Código de salida del proceso |
| `status` | execution_status | No | Estado de la ejecución de la herramienta |
| `config_hash` | CHAR(64) | Sí | SHA-256 del fichero de configuración de la herramienta en el momento de la ejecución |
| `command_summary` | TEXT | Sí | Resumen del comando ejecutado (sin credenciales) |

---

### 4.5 `artifact`

Evidencia bruta relevante generada por una herramienta. Almacena metadatos, la referencia al almacenamiento externo y, cuando el formato es JSON o texto UTF-8, un sobre JSONB versionado con su contenido. Los binarios, corpus, firmware y comprimidos permanecen en disco o en Jenkins artifact storage.

Tipos de artefacto representados: fichero SARIF (CodeQL), informe JSON (Grype, OWASP DC), SBOM CycloneDX (Syft, EMBA), binario compilado, rootfs comprimido, informe HTML de EMBA, corpus de fuzzing, crash reproducer y logs clave.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `tool_run_id` | UUID FK | No | Herramienta que generó el artefacto |
| `artifact_type` | artifact_type | No | Tipo de artefacto |
| `logical_name` | VARCHAR(200) | No | Nombre lógico: `codeql.sarif`, `sbom-source.cyclonedx.json`, `mosquitto`, etc. |
| `storage_uri` | TEXT | No | URI de almacenamiento: ruta local o referencia a Jenkins artifacts |
| `sha256` | CHAR(64) | Sí | Hash SHA-256 del fichero. NULL si no pudo calcularse en el momento del registro |
| `size_bytes` | BIGINT | Sí | Tamaño del artefacto en bytes |
| `evidence` | JSONB | Sí | Sobre versionado con el JSON estructurado o texto UTF-8. NULL para binarios y comprimidos |
| `retention_policy` | VARCHAR(120) | No | Política de retención: `default`, `permanent`, `short_term` |
| `created_at` | TIMESTAMPTZ | No | Momento de creación del registro |

---

### 4.6 `product_component`

Componente normalizado del inventario de producto para una ejecución concreta. No es el SBOM bruto: es la conclusión del ETL sobre todas las fuentes disponibles (Syft, EMBA, manual-manifest, revisión manual). Cada componente en esta tabla tiene al menos una evidencia en `component_source_evidence`.

El campo `included_in_product_build` distingue los componentes que forman parte del build del producto de componentes declarados solo para inventario, análisis o seguimiento.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `execution_id` | UUID FK | No | Ejecución de análisis a la que pertenece el inventario |
| `name` | VARCHAR(220) | No | Nombre normalizado del componente |
| `version` | VARCHAR(120) | Sí | Versión. NULL si no pudo determinarse |
| `purl` | TEXT | Sí | Package URL (PURL) normalizado. Referencia canónica para correlación de vulnerabilidades |
| `cpe` | TEXT | Sí | CPE 2.3 cuando el PURL no es suficiente (p.ej. cJSON con Grype) |
| `component_role` | component_role | No | Rol del componente: `product_dependency`, `optional_dependency`, `runtime_dependency`, etc. |
| `included_in_product_build` | BOOLEAN | No | TRUE si el componente forma parte del build del producto |
| `included_in_runtime_artifact` | BOOLEAN | No | FALSE si el componente no se incluye en el artefacto de ejecución final |
| `confidence` | NUMERIC(5,2) | No | Confianza de la detección en el rango [0.00, 1.00] |
| `manually_reviewed` | BOOLEAN | No | TRUE si un ingeniero ha revisado manualmente este componente |
| `review_status` | review_status | No | Estado de la revisión: `auto_accepted`, `needs_review`, `reviewed`, `rejected` |
| `notes` | TEXT | Sí | Notas del revisor |

---

### 4.7 `component_source_evidence`

Evidencia que justifica la existencia de un `product_component`. Preserva los datos brutos de cada fuente (PURL crudo, CPE crudo, ruta en el SBOM original) sin fusionarlos con el dato normalizado. Permite:

- Auditar la procedencia de cada componente del inventario.
- Saber si un componente fue detectado automáticamente o declarado manualmente.
- Detectar discrepancias entre las distintas fuentes (Syft vs EMBA vs manual-manifest).

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `product_component_id` | UUID FK | No | Componente al que pertenece esta evidencia |
| `source_type` | source_type | No | Tipo de fuente: `syft_sbom`, `emba_sbom`, `manual_manifest`, `manual_review`, etc. |
| `tool_run_id` | UUID FK | Sí | Ejecución de la herramienta que generó la evidencia. NULL si la fuente es manual |
| `artifact_id` | UUID FK | Sí | Artefacto (SBOM, manifiesto) del que se extrajo la evidencia. NULL si la fuente es manual |
| `raw_component_ref` | TEXT | Sí | Referencia cruda al componente en la fuente original |
| `raw_name` | VARCHAR(220) | Sí | Nombre tal como aparece en la fuente |
| `raw_version` | VARCHAR(120) | Sí | Versión tal como aparece en la fuente |
| `raw_purl` | TEXT | Sí | PURL antes de normalización |
| `raw_cpe` | TEXT | Sí | CPE antes de normalización |
| `evidence_path` | TEXT | Sí | Ruta dentro del artefacto donde se encontró el componente |
| `confidence` | NUMERIC(5,2) | No | Confianza de esta evidencia concreta en el rango [0.00, 1.00] |

---

### 4.8 `vulnerability`

Catálogo global de vulnerabilidades normalizadas. Actúa como lookup table compartida entre ejecuciones y proyectos. La restricción `UNIQUE(source, vulnerability_id)` garantiza que la misma CVE no se duplica.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria interna |
| `vulnerability_id` | VARCHAR(100) | No | Identificador externo: `CVE-YYYY-NNNNN`, `GHSA-xxx`, `OSV-YYYY-NNNNN` |
| `source` | VARCHAR(80) | No | Fuente de la vulnerabilidad: `nvd`, `github`, `osv`, `grype-internal` |
| `description` | TEXT | Sí | Descripción completa |
| `base_severity` | severity_level | No | Severidad base de la vulnerabilidad (NVD/CVSS) |
| `cvss_score` | NUMERIC(3,1) | Sí | Puntuación CVSS numérica (0.0–10.0) |
| `cvss_vector` | TEXT | Sí | Vector CVSS proporcionado por la herramienta/feed |
| `epss_score` | NUMERIC(7,5) | Sí | Probabilidad de explotación en 30 días [0, 1] |
| `epss_percentile` | NUMERIC(7,5) | Sí | Percentil EPSS respecto al total de vulnerabilidades conocidas |
| `cwe_ids` | TEXT | Sí | Lista de CWE separada por comas |
| `data_source_url` | TEXT | Si | URL canonica de la fuente cuando la herramienta la proporciona |
| `reference_urls` | JSONB | Si | Lista de URLs de referencia entregadas por la herramienta o feed |
| `risk_score` | NUMERIC(10,5) | Si | Puntuacion de priorizacion proporcionada por la herramienta/feed |

**Restricción:** `UNIQUE(source, vulnerability_id)`

---

### 4.9 `sca_finding`

Hallazgo de análisis de composición de software: un componente del inventario afectado por una vulnerabilidad conocida, detectado por Grype u OWASP Dependency-Check.

El campo `product_impact` es crítico: vale `FALSE` cuando el componente no forma parte del build ni del artefacto runtime del producto. Esto evita que componentes inventariados solo para seguimiento contaminen las métricas de riesgo del producto real.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `tool_run_id` | UUID FK | No | Herramienta que detectó el hallazgo |
| `product_component_id` | UUID FK | No | Componente afectado |
| `vulnerability_id` | UUID FK | No | Vulnerabilidad que afecta al componente |
| `source_evidence_id` | UUID FK | Sí | Evidencia de origen del componente. NULL si la correlación fue directa |
| `match_type` | VARCHAR(120) | No | Tipo de coincidencia: `exact`, `cpe`, `purl`, `semantic-version`, etc. |
| `reported_severity` | severity_level | No | Severidad reportada por la herramienta (puede diferir de `vulnerability.base_severity`) |
| `detection_phase` | detection_phase | No | Fase en que se detectó: `source`, `sbom`, `vendoring`, `firmware`, `unknown`. |
| `product_impact` | BOOLEAN | No | FALSE para componentes no incluidos en el producto |
| `fix_available` | BOOLEAN | No | TRUE si la herramienta ha identificado una versión que corrige la vulnerabilidad |
| `fix_versions` | TEXT | Sí | Versiones de corrección, separadas por coma |
| `fingerprint` | CHAR(64) | Sí | Identidad estable del hallazgo SCA entre ejecuciones |
| `fingerprint_algorithm` | VARCHAR(120) | Sí | Algoritmo usado para calcular el fingerprint |
| `status` | finding_status | No | Estado del hallazgo en el ciclo de triaje |
| `scanner_evidence` | JSONB | Sí | Evidencia estructurada y acotada de las coincidencias reportadas por el escáner |

---

### 4.10 `sast_finding`

Hallazgo de análisis estático de seguridad, generado por CodeQL o Coverity. Cada hallazgo tiene al menos una ubicación en `sast_finding_location`.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `tool_run_id` | UUID FK | No | Herramienta que detectó el hallazgo |
| `rule_id` | VARCHAR(200) | No | Identificador de la regla (p.ej. `cpp/use-after-free` en CodeQL) |
| `rule_name` | VARCHAR(200) | No | Nombre descriptivo de la regla |
| `message` | TEXT | No | Mensaje del hallazgo |
| `severity` | severity_level | No | Severidad del hallazgo |
| `security_severity` | NUMERIC(3,1) | Sí | Score de seguridad SARIF (0.0–10.0) |
| `precision` | VARCHAR(80) | Sí | Precisión declarada: `high`, `medium`, `low`, `very-high` |
| `category` | VARCHAR(120) | Sí | Categoría del hallazgo: `security`, `correctness`, `maintainability` |
| `cwe_ids` | TEXT | Sí | CWEs asociados, separados por coma |
| `fingerprint` | CHAR(64) | Sí | Identidad estable del hallazgo entre ejecuciones |
| `fingerprint_algorithm` | VARCHAR(120) | Sí | Algoritmo o fuente usada para calcular el fingerprint |
| `status` | finding_status | No | Estado del hallazgo en esa ejecución |

---

### 4.11 `sast_finding_location`

Ubicación o traza de un hallazgo SAST. Un hallazgo puede tener múltiples filas representando la ubicación principal, trazas de flujo de datos entre source y sink, o eventos de ejecución simbólica derivados de SARIF o Coverity.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `finding_id` | UUID FK | No | Hallazgo al que pertenece esta ubicación |
| `file_path` | TEXT | No | Ruta del fichero fuente |
| `start_line` | INTEGER | No | Línea de inicio |
| `end_line` | INTEGER | Sí | Línea de fin. NULL si es una ubicación puntual |
| `start_column` | INTEGER | Sí | Columna de inicio |
| `end_column` | INTEGER | Sí | Columna de fin |
| `function_name` | VARCHAR(200) | Sí | Función en la que se encuentra la ubicación |
| `message` | TEXT | Sí | Mensaje contextual asociado a esta ubicación concreta |

---

### 4.12 `finding_triage`

Decisión persistente de revisión por proyecto, tipo de hallazgo y fingerprint. Permite que un hallazgo SAST, SCA u otro tipo conserve su clasificación si reaparece en ejecuciones futuras.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `project_id` | UUID FK | No | Proyecto al que aplica la decision |
| `finding_type` | VARCHAR(40) | No | Tipo logico del hallazgo: `sast`, `sca`, `secret`, etc. |
| `fingerprint` | CHAR(64) | No | Identidad estable del hallazgo |
| `status` | finding_status | No | Estado de triage persistente |
| `comment` | TEXT | Sí | Comentario de revisión |
| `reviewed_by` | VARCHAR(160) | Sí | Usuario o sistema que reviso el hallazgo |
| `reviewed_at` | TIMESTAMPTZ | Sí | Momento de revisión |
| `created_at` | TIMESTAMPTZ | No | Fecha de creacion |
| `updated_at` | TIMESTAMPTZ | No | Fecha de última actualización |

---

### 4.13 `security_control_manual_assessment`

Evaluación persistente, por proyecto, de los controles de seguridad manuales del catálogo de auditoría. No almacena el estado de controles automáticos o semiautomáticos derivados de hallazgos, resultados de herramientas o artefactos, para evitar duplicar información y generar estados obsoletos.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `project_id` | UUID FK | No | Proyecto al que aplica la evaluación manual |
| `catalog_version` | VARCHAR(40) | No | Versión del catálogo de controles usada en la evaluación |
| `control_id` | VARCHAR(40) | No | Identificador estable del control manual, por ejemplo `CTL-GOV-01` |
| `status` | security_control_status | No | Estado asignado por el auditor: `fulfilled`, `partial`, `not_fulfilled`, `not_evaluated`, `not_applicable` |
| `reviewer_comment` | TEXT | Sí | Comentario del auditor |
| `reviewed_by` | VARCHAR(160) | Sí | Usuario o rol que revisó el control |
| `reviewed_at` | TIMESTAMPTZ | No | Momento de la revisión |
| `created_at` | TIMESTAMPTZ | No | Fecha de creación |
| `updated_at` | TIMESTAMPTZ | No | Fecha de última actualización |

**Restricción:** `UNIQUE(project_id, catalog_version, control_id)`

---

### 4.14 `compliance_finding`

Hallazgo de cumplimiento normativo detectado por Coverity: violación de una regla del estándar SEI CERT C, MISRA C 2012 u otro estándar de codificación segura configurado en el análisis.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `tool_run_id` | UUID FK | No | Herramienta que detectó el hallazgo |
| `standard` | VARCHAR(120) | No | Estándar aplicado: `CERT_C`, `MISRA_C_2012`, `AUTOSAR_CPP` |
| `rule_id` | VARCHAR(160) | No | Identificador de la regla: `MEM30-C`, `MISRA-C:2012-Rule-15.5` |
| `rule_name` | VARCHAR(220) | No | Nombre descriptivo de la regla |
| `message` | TEXT | No | Descripción de la violación |
| `severity` | severity_level | No | Severidad del hallazgo |
| `file_path` | TEXT | No | Fichero donde se detectó la violación |
| `start_line` | INTEGER | No | Línea donde se detectó la violación |
| `status` | finding_status | No | Estado del hallazgo |

---

### 4.15 `secret_finding`

Secreto detectado por Gitleaks u otra herramienta de escaneo de credenciales. Por seguridad, no se almacena el valor del secreto ni su hash; solo la ubicación y los metadatos necesarios para el triaje y la remediación.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `tool_run_id` | UUID FK | No | Herramienta que detectó el secreto |
| `detector` | VARCHAR(120) | No | Nombre del detector activado: `generic-api-key`, `private-key`, `jwt`, `aws-access-token` |
| `rule_id` | VARCHAR(200) | No | Identificador de la regla del detector |
| `description` | TEXT | Sí | Descripción del tipo de secreto |
| `file_path` | TEXT | No | Fichero donde se encontró el secreto |
| `start_line` | INTEGER | No | Línea de inicio |
| `end_line` | INTEGER | Sí | Línea de fin |
| `fingerprint` | CHAR(64) | Sí | Identidad estable del hallazgo entre ejecuciones |
| `fingerprint_algorithm` | VARCHAR(120) | Sí | Algoritmo usado para calcular el fingerprint |
| `status` | finding_status | No | Estado del hallazgo |

---

### 4.16 `fuzzing_result`

Resumen de una campaña de fuzzing con libFuzzer para un harness concreto. El número de crashes no se almacena como campo (`crashes_count` eliminado): se calcula como `COUNT(*) FROM fuzzing_crash WHERE fuzzing_result_id = ?` para evitar inconsistencias entre el contador y los registros reales.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `tool_run_id` | UUID FK | No | Ejecución de libFuzzer |
| `harness_name` | VARCHAR(200) | No | Nombre del harness ejecutado: `fuzz_mqtt_parse`, `fuzz_tls_connect` |
| `corpus_count` | INTEGER | No | Número de entradas del corpus al inicio de la campaña |
| `persistent_corpus_used` | BOOLEAN | No | TRUE si se fusionó corpus persistente externo antes de ejecutar |
| `persistent_synced` | BOOLEAN | No | TRUE si las entradas nuevas se sincronizaron al corpus persistente al terminar |
| `execs_total` | BIGINT | No | Total de ejecuciones realizadas durante la campaña |
| `execs_per_sec` | NUMERIC(12,2) | Sí | Velocidad de ejecución media |
| `coverage_units` | INTEGER | Sí | Unidades de cobertura al final (bloques, ramas o aristas según la instrumentación) |
| `peak_rss_mb` | INTEGER | Sí | Pico de memoria RSS en megabytes |
| `status` | execution_status | No | Estado de la campaña: `success`, `failed`, `timeout`, etc. |

---

### 4.17 `fuzzing_crash`

Crash individual detectado durante una campaña de fuzzing. Cada crash referencia el reproducer (fichero input que causó el crash) como un `artifact` de tipo `crash_report`.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `fuzzing_result_id` | UUID FK | No | Campaña de fuzzing en la que se detectó el crash |
| `crash_artifact_id` | UUID FK | Sí | Reproducer almacenado como Artifact. Nullable: puede estar ausente si el pipeline falló antes del archivado |
| `signal` | VARCHAR(80) | Sí | Señal POSIX recibida: `SIGSEGV`, `SIGABRT`, `SIGBUS`, etc. |
| `sanitizer` | VARCHAR(120) | Sí | Sanitizer que detectó el error: `AddressSanitizer`, `UndefinedBehaviorSanitizer`, `MemorySanitizer` |
| `crash_type` | VARCHAR(160) | No | Tipo de crash: `heap-buffer-overflow`, `stack-overflow`, `use-after-free`, `undefined-behavior` |
| `stacktrace_hash` | CHAR(64) | Sí | SHA-256 del stacktrace normalizado. Permite deduplicar crashes con la misma causa raíz |
| `status` | finding_status | No | Estado del crash en el ciclo de triaje |

---

### 4.18 `firmware_analysis_result`

Resumen del análisis EMBA sobre el rootfs o firmware del producto. `status` no se duplica: se obtiene directamente de `tool_run`; la duración se calcula con `finished_at - started_at`. `findings_count` es un campo de conveniencia para el dashboard; el detalle de los hallazgos individuales se encuentra en los `sca_finding` con `detection_phase = 'firmware'`.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `tool_run_id` | UUID FK | No | Ejecución de EMBA |
| `firmware_artifact_id` | UUID FK | No | Artefacto de firmware analizado (rootfs.tar.gz o ELF como fallback) |
| `target_type` | VARCHAR(80) | No | Tipo de objetivo: `rootfs_tar`, `elf_binary`, `firmware_image` |
| `modules_executed` | INTEGER | Sí | Número de módulos EMBA ejecutados |
| `findings_count` | INTEGER | Sí | Número total de hallazgos reportados por EMBA (resumen de conveniencia) |
| `cve_binary_tool_used` | BOOLEAN | No | TRUE si EMBA invocó `cve-binary-tool` durante el análisis |
| `sbom_generated` | BOOLEAN | No | TRUE si EMBA generó un SBOM durante el análisis |

---

### 4.19 `hardening_result`

Resultado de `checksec` sobre un binario ELF compilado. Verifica la presencia de las protecciones de hardening activadas durante la compilación.

| Campo | Tipo | Nulable | Descripción |
|---|---|---|---|
| `id` | UUID | No | Clave primaria |
| `tool_run_id` | UUID FK | No | Ejecución de checksec |
| `artifact_id` | UUID FK | No | Binario analizado |
| `binary_path` | TEXT | No | Ruta del binario dentro del workspace |
| `arch` | VARCHAR(80) | No | Arquitectura del binario: `x86_64`, `arm`, `aarch64`, etc. |
| `nx` | BOOLEAN | No | NX/DEP activo: páginas de datos no ejecutables |
| `pie` | BOOLEAN | No | PIE activo: ejecutable independiente de posición (necesario para ASLR) |
| `relro` | VARCHAR(80) | No | RELRO: `full`, `partial` o `none`. Se requiere `full` en la política del proyecto |
| `canary` | BOOLEAN | No | Stack canary activo: protección contra desbordamiento de pila |
| `fortify_source` | BOOLEAN | No | FORTIFY_SOURCE activo: funciones libc peligrosas sustituidas por versiones con comprobación de límites |
| `stripped` | BOOLEAN | No | TRUE si el binario tiene los símbolos de depuración eliminados |
| `passed` | BOOLEAN | No | TRUE si el binario supera la política de hardening definida para el proyecto |

---

## 5. Relaciones

El modelo define 23 claves foráneas organizadas en cinco grupos funcionales:

### 5.1 Cadena de ejecución

| FK | Tabla origen | Tabla destino | Cardinalidad | Notas |
|---|---|---|---|---|
| `project_id` | `analysis_execution` | `project` | N:1 | Un proyecto tiene muchas ejecuciones |
| `vulnerability_bundle_id` | `analysis_execution` | `vulnerability_bundle` | N:0..1 | Bundle opcional; NULL en ejecuciones CI sin bundle |
| `execution_id` | `tool_run` | `analysis_execution` | N:1 | Una ejecución contiene muchas ejecuciones de herramientas |
| `tool_run_id` | `artifact` | `tool_run` | N:1 | Todo artefacto nace de una ejecución de herramienta |

### 5.2 Inventario de componentes (Product BOM)

| FK | Tabla origen | Tabla destino | Cardinalidad | Notas |
|---|---|---|---|---|
| `execution_id` | `product_component` | `analysis_execution` | N:1 | El inventario se consolida por ejecución; no hay ToolRun intermedio |
| `product_component_id` | `component_source_evidence` | `product_component` | N:1 (mín. 1) | Todo componente tiene al menos una evidencia de origen |
| `tool_run_id` | `component_source_evidence` | `tool_run` | N:0..1 | NULL para evidencias de revisión manual |
| `artifact_id` | `component_source_evidence` | `artifact` | N:0..1 | NULL para evidencias sin artefacto fuente |

### 5.3 Hallazgos SCA

| FK | Tabla origen | Tabla destino | Cardinalidad | Notas |
|---|---|---|---|---|
| `tool_run_id` | `sca_finding` | `tool_run` | N:1 | Herramienta que detectó el hallazgo |
| `product_component_id` | `sca_finding` | `product_component` | N:1 | Componente afectado |
| `vulnerability_id` | `sca_finding` | `vulnerability` | N:1 | Vulnerabilidad que afecta al componente |
| `source_evidence_id` | `sca_finding` | `component_source_evidence` | N:0..1 | Evidencia de origen del componente; nullable |

### 5.4 Hallazgos de análisis estático y secretos

| FK | Tabla origen | Tabla destino | Cardinalidad | Notas |
|---|---|---|---|---|
| `tool_run_id` | `sast_finding` | `tool_run` | N:1 | — |
| `finding_id` | `sast_finding_location` | `sast_finding` | N:1 (mín. 1) | Todo hallazgo SAST tiene al menos una ubicación |
| `tool_run_id` | `compliance_finding` | `tool_run` | N:1 | — |
| `tool_run_id` | `secret_finding` | `tool_run` | N:1 | — |

### 5.5 Hallazgos operacionales

| FK | Tabla origen | Tabla destino | Cardinalidad | Notas |
|---|---|---|---|---|
| `tool_run_id` | `fuzzing_result` | `tool_run` | N:1 | — |
| `fuzzing_result_id` | `fuzzing_crash` | `fuzzing_result` | N:1 | — |
| `crash_artifact_id` | `fuzzing_crash` | `artifact` | N:0..1 | Nullable; el reproducer puede no haberse guardado |
| `tool_run_id` | `firmware_analysis_result` | `tool_run` | N:1 | — |
| `firmware_artifact_id` | `firmware_analysis_result` | `artifact` | N:1 | ON DELETE RESTRICT |
| `tool_run_id` | `hardening_result` | `tool_run` | N:1 | — |
| `artifact_id` | `hardening_result` | `artifact` | N:1 | ON DELETE RESTRICT |

---

## 6. Decisiones de diseño relevantes

### 6.1 Sin `SecurityTool` como catálogo separado

`tool_run` almacena directamente `tool_name` y `tool_version`. Un catálogo de herramientas sería una tabla de referencia con valor limitado en el alcance del prototipo: solo añadiría un JOIN sin aportar consultas adicionales relevantes. La combinación `(tool_name, tool_version)` es suficiente para identificar la herramienta con fidelidad operativa.

### 6.2 Sin `execution_id` en las tablas de hallazgo

`sca_finding`, `sast_finding`, `compliance_finding`, `secret_finding`, `fuzzing_result`, `firmware_analysis_result` y `hardening_result` referencian únicamente `tool_run`. La ejecución, el proyecto y el bundle se obtienen transitivamente vía `tool_run → analysis_execution`. Esto elimina redundancia y el riesgo de inconsistencia entre una `execution_id` directa y la `execution_id` de `tool_run`.

La excepción es `product_component`, que referencia directamente `analysis_execution` porque no existe un `tool_run` intermedio: el inventario de componentes es un resultado consolidado de la ejecución, no de una herramienta específica.

### 6.3 `vulnerability` como lookup table global

La restricción `UNIQUE(source, vulnerability_id)` garantiza que la misma CVE no se duplica entre ejecuciones. El ETL verifica si la vulnerabilidad ya existe antes de insertar; si existe, reutiliza el registro. Esto permite que distintas ejecuciones, incluso de distintos proyectos, compartan el catálogo de vulnerabilidades y facilita consultas cruzadas.

### 6.4 `crashes_count` como campo derivado

`fuzzing_result.crashes_count` se eliminó. El conteo se obtiene siempre mediante `SELECT COUNT(*) FROM fuzzing_crash WHERE fuzzing_result_id = ?`. Mantener un contador desnormalizado introduciría el riesgo de inconsistencia si un crash se elimina o se añade fuera del flujo normal del ETL.

### 6.5 `firmware_analysis_result` sin duración ni `status`

Ambos campos están disponibles en `tool_run` del mismo análisis. Duplicarlos en `firmware_analysis_result` violaría el principio de tener un único punto de verdad para la información de ejecución de una herramienta.

### 6.6 Artefactos pesados fuera de la base de datos

Los ficheros SARIF, SBOM, informes HTML de EMBA, corpus, crash reproducers y logs extensos no se almacenan en la base de datos. Se guardan en disco o en el almacenamiento de Jenkins y se referencian mediante `artifact.storage_uri`. Esto mantiene el tamaño de la base de datos controlado y evita penalizaciones de rendimiento en las operaciones habituales del dashboard.

### 6.7 `ON DELETE` policies

- `ON DELETE CASCADE`: tablas de hallazgos y resultados (si se elimina una ejecución, se eliminan todos sus resultados).
- `ON DELETE SET NULL`: referencias opcionales (`vulnerability_bundle_id` en `analysis_execution`, `crash_artifact_id` en `fuzzing_crash`).
- `ON DELETE RESTRICT`: `firmware_artifact_id` en `firmware_analysis_result` y `artifact_id` en `hardening_result`. Un artefacto no puede eliminarse si tiene análisis asociados; requiere eliminar el análisis primero.
