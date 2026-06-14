# Documentación técnica del código

## 1. Propósito del sistema

CipherBit DevSecOps es una plataforma DevSecOps orientada a redes locales aisladas. El sistema centraliza resultados de herramientas de seguridad, los normaliza, los persiste en PostgreSQL y los presenta en una consola web para análisis, revisión y auditoría.

## 2. Alcance documental

Este documento cubre el código fuente funcional del repositorio:

| Área | Ruta | Tecnología | Responsabilidad principal |
| --- | --- | --- | --- |
| Ingesta | `ingestor/src/ingestor` | Python 3.11 | Lectura, normalización y persistencia de resultados de herramientas DevSecOps. |
| API | `backend/app` | FastAPI, SQLAlchemy, Pydantic | Exposición de datos, métricas, reportes y operaciones de revisión. |
| Interfaz | `frontend/src` | React, TypeScript, Vite | Consola web de visualización, filtrado, revisión y descarga de informes. |
| Automatización | `ci`, `scripts`, `infra` | Shell, Docker Compose | Construcción, verificación offline y despliegue local. |

Quedan fuera del detalle fichero a fichero los artefactos binarios, imágenes, ficheros de bloqueo de dependencias y fixtures de prueba, aunque se documenta su función dentro del flujo global.

## 3. Arquitectura general

### 3.1. Flujo de datos

1. Jenkins u otro proceso local genera artefactos de análisis en un directorio de resultados.
2. `ingestor` detecta ficheros conocidos, ejecuta parsers específicos y construye modelos normalizados.
3. `ingestor` calcula identidades, fingerprints, evidencias y relaciones entre componentes, vulnerabilidades y hallazgos.
4. `ingestor` persiste los datos normalizados en PostgreSQL según el modelo relacional `schema_v45.sql`.
5. `backend` consulta la base de datos en modo principalmente analítico y expone endpoints REST.
6. `frontend` consume la API, muestra paneles de control, tablas, paneles laterales de detalle y acciones de triaje.
7. Los reportes PDF se generan en el backend a partir de plantillas HTML/Jinja y datos agregados.

### 3.2. Principios de diseño observados

| Principio | Aplicación en el código |
| --- | --- |
| Separación de responsabilidades | Parsers, normalización, persistencia, API, dominio de UI y presentación están separados. |
| Operación air-gapped | Dependencias fijadas, cachés offline, registry interno y ausencia de descargas en ejecución. |
| Persistencia trazable | Los artefactos pesados se conservan fuera de BBDD; la base almacena metadatos, hashes y rutas. |
| Contratos tipados | Dataclasses en ingesta, modelos SQLAlchemy, esquemas Pydantic y tipos TypeScript. |
| Revisión auditable | Los estados de triaje y las evaluaciones manuales se separan de los hallazgos originales. |

## 4. Ingestor

### 4.1. Responsabilidad

El paquete `ingestor` transforma salidas heterogéneas de herramientas de seguridad en registros normalizados compatibles con el modelo relacional v4.5. Su dependencia principal es la biblioteca estándar de Python; la conexión a PostgreSQL se resuelve de forma diferida mediante drivers disponibles en el entorno.

### 4.2. Flujo interno

1. `cli.py` construye la configuración desde argumentos de línea de comandos.
2. `config.py` valida rutas, metadatos de ejecución y parámetros obligatorios.
3. `orchestrator.py` coordina la detección de artefactos, parsers, normalización y persistencia.
4. Los módulos de `parsers/` transforman formatos específicos a dataclasses normalizadas.
5. `normalize.py` consolida componentes detectados por varias fuentes.
6. `execution_persistence.py` resuelve relaciones y usa `loaders/` para insertar o actualizar datos.
7. `db.py` gestiona transacciones.

### 4.3. Módulos raíz

| Fichero | Responsabilidad |
| --- | --- |
| `__init__.py` | Declara el paquete de ingesta. |
| `bundle_metadata.py` | Localiza y valida metadatos de bundles de vulnerabilidades, incluyendo manifiestos legacy y estados de Grype. |
| `cli.py` | Define la interfaz de línea de comandos, modo dry-run y salida resumida. |
| `component_identifiers.py` | Extrae identificadores PURL y CPE desde estructuras anidadas. |
| `config.py` | Representa la configuración de ingesta y aplica validaciones de entrada. |
| `db.py` | Crea conexiones y transacciones PostgreSQL con el driver disponible. |
| `execution_persistence.py` | Orquesta la persistencia completa de una ejecución, tool runs, artefactos, componentes, vulnerabilidades y hallazgos. |
| `filesystem.py` | Resuelve rutas relativas y absolutas dentro del árbol de resultados. |
| `hashing.py` | Calcula hashes estables de ficheros y valores lógicos. |
| `models.py` | Define dataclasses normalizadas, enumeraciones válidas y resúmenes de ingesta. |
| `normalize.py` | Agrupa componentes equivalentes, fusiona evidencias y calcula estados de revisión. |
| `orchestrator.py` | Punto central de coordinación de parsers, artefactos, normalización y persistencia. |
| `parse_context.py` | Mantiene el estado incremental de parsing y metadatos de ejecución de herramientas. |
| `sast_evidence.py` | Obtiene fragmentos de código y evidencias de ubicación para hallazgos SAST. |
| `severity.py` | Normaliza severidades procedentes de distintas herramientas. |
| `tool_catalog.py` | Declara claves estables de tool runs y nombres canónicos de herramientas. |

### 4.4. Parsers

| Fichero | Entrada esperada | Salida normalizada |
| --- | --- | --- |
| `parsers/checksec.py` | `hardening/checksec.json` | `NormalizedHardeningResult`. |
| `parsers/coverity.py` | `coverity-standard.json`, `coverity-cert.json`, `coverity-misra.json` | Hallazgos SAST y compliance. |
| `parsers/cyclonedx.py` | SBOM CycloneDX | Componentes brutos y evidencias de inventario. |
| `parsers/cyclonedx_vex.py` | CycloneDX VEX de EMBA | Componentes, vulnerabilidades y hallazgos SCA firmware. |
| `parsers/emba.py` | `f50_base_aggregator.csv` o `.txt` | Resumen de análisis firmware. |
| `parsers/fuzzing.py` | Directorios libFuzzer | Resultados de campañas y crashes. |
| `parsers/gitleaks.py` | `gitleaks.json` | Hallazgos de secretos sin persistir el valor sensible. |
| `parsers/grype.py` | JSON de Grype | Componentes, vulnerabilidades y hallazgos SCA. |
| `parsers/owaspdc.py` | OWASP Dependency-Check JSON | Componentes, vulnerabilidades y hallazgos SCA. |
| `parsers/sarif_codeql.py` | SARIF CodeQL | Hallazgos SAST con ubicaciones y fingerprints. |

### 4.5. Loaders

| Fichero | Tabla o entidad principal |
| --- | --- |
| `loaders/artifact_loader.py` | `artifact`. |
| `loaders/component_loader.py` | `product_component`, `component_source_evidence`. |
| `loaders/compliance_loader.py` | `compliance_finding`. |
| `loaders/execution_loader.py` | `project`, `analysis_execution`, `tool_run` y transición de estados. |
| `loaders/firmware_loader.py` | `firmware_analysis_result`. |
| `loaders/fuzzing_loader.py` | `fuzzing_result`, `fuzzing_crash`. |
| `loaders/hardening_loader.py` | `hardening_result`. |
| `loaders/sast_loader.py` | `sast_finding`, `sast_finding_location`. |
| `loaders/sca_loader.py` | `sca_finding`. |
| `loaders/secret_loader.py` | `secret_finding`. |
| `loaders/vulnerability_bundle_loader.py` | `vulnerability_bundle`. |
| `loaders/vulnerability_loader.py` | `vulnerability`. |

### 4.6. Modelos normalizados principales

| Modelo | Uso |
| --- | --- |
| `ArtifactSpec` | Representa un artefacto detectado y asociado a un tool run. |
| `ToolRunPlan` | Define una ejecución lógica de herramienta antes de persistirla. |
| `NormalizedSastFinding` | Hallazgo SAST con regla, severidad, fingerprint y ubicaciones. |
| `NormalizedScaFinding` | Relación vulnerable entre componente y vulnerabilidad. |
| `NormalizedComponent` | Componente consolidado tras fusionar evidencias. |
| `NormalizedVulnerability` | Vulnerabilidad deduplicada por fuente e identificador. |
| `NormalizedSecretFinding` | Hallazgo de secreto sin almacenar el secreto detectado. |
| `NormalizedFuzzingResult` | Métricas de campaña de fuzzing. |
| `NormalizedHardeningResult` | Estado de controles binarios como NX, PIE, RELRO o Canary. |
| `ParsedResults` | Contenedor global producido por los parsers. |
| `IngestSummary` | Resumen cuantitativo de la ingesta. |

## 5. Backend

### 5.1. Responsabilidad

El backend es una API FastAPI que consulta el esquema relacional generado por el ingestor. Expone endpoints versionados, aplica validación de entrada/salida con Pydantic, organiza consultas mediante repositorios y genera informes PDF.

### 5.2. Capas

| Capa | Ruta | Función |
| --- | --- | --- |
| Aplicación | `app/main.py` | Crea FastAPI, CORS, logging, rutas y manejadores de errores. |
| Configuración | `app/core` | Variables de entorno, logging y errores de dominio. |
| Base de datos | `app/db` | Sesiones SQLAlchemy y mapeo ORM del esquema v4.5. |
| API | `app/api/v1` | Routers y endpoints versionados. |
| Repositorios | `app/repositories` | Consultas, agregaciones, paginación y mutaciones controladas. |
| Esquemas | `app/schemas` | Contratos Pydantic de entrada y salida. |
| Reportes | `app/reports` | Construcción de contextos y generación de PDFs. |
| Controles | `app/security_controls` | Catálogo, evaluación automática y composición de auditorías. |

### 5.3. Endpoints versionados

Todos los endpoints se montan bajo `/api/v1`.

| Dominio | Endpoints principales |
| --- | --- |
| Salud | `GET /health`. |
| Proyectos | `GET /projects`, `GET /projects/{project_id}`, `GET /projects/{project_id}/executions`. |
| Componentes manuales | `GET/POST/PATCH/DELETE /projects/{project_id}/manual-components`, exportación CycloneDX y comprobación de solape. |
| Ejecuciones | Detalle, herramientas, artefactos y catálogo/descarga de evidencias principales persistidas. |
| Resumen | `GET /executions/{execution_id}/summary`. |
| SAST | Resumen, listado paginado, triaje e historial. |
| SCA | Resumen, listado paginado, detalle, triaje manual, historial y evaluación determinista. |
| Secretos | Resumen, listado paginado, triaje e historial. |
| SBOM/componentes | Resumen de inventario, componentes básicos y componentes enriquecidos. |
| Hardening | Resumen y resultados paginados. |
| Fuzzing | Resumen, campañas paginadas y crashes paginados. |
| CVE monitor | Última ejecución, ejecuciones disponibles y reportes PDF. |
| Reportes | Descarga de reportes SCA y SAST en PDF. |
| Controles de seguridad | Auditoría de controles, exportación PDF y evaluaciones manuales por proyecto. |

### 5.4. Modelos ORM

| Modelo | Tabla | Descripción |
| --- | --- | --- |
| `Project` | `project` | Proyecto analizado y metadatos generales. |
| `VulnerabilityBundle` | `vulnerability_bundle` | Bundle offline de vulnerabilidades usado por ejecuciones. |
| `AnalysisExecution` | `analysis_execution` | Ejecución de análisis CI, reanálisis offline o prueba manual. |
| `ToolRun` | `tool_run` | Ejecución individual de herramienta. |
| `Artifact` | `artifact` | Metadatos y rutas de artefactos producidos. |
| `ProductComponent` | `product_component` | Componente de producto consolidado. |
| `ComponentSourceEvidence` | `component_source_evidence` | Evidencia que justifica la presencia de un componente. |
| `ManualComponent` | `manual_component` | Componente declarado manualmente por proyecto. |
| `SecurityControlManualAssessment` | `security_control_manual_assessment` | Evaluación manual persistida de controles. |
| `Vulnerability` | `vulnerability` | Vulnerabilidad deduplicada por fuente e identificador. |
| `ScaFinding` | `sca_finding` | Asociación componente-vulnerabilidad. |
| `SastFinding` | `sast_finding` | Hallazgo de análisis estático. |
| `SastFindingLocation` | `sast_finding_location` | Ubicación de un hallazgo SAST. |
| `AiRecommendation` | `ai_recommendation` | Recomendación de mitigación SAST generada localmente. |
| `ScaDeterministicAssessment` | `sca_deterministic_assessment` | Evaluación SCA determinista, explicable y versionada, separada de la decisión humana. |
| `FindingTriage` | `finding_triage` | Estado revisado por fingerprint y tipo de hallazgo. |
| `ComplianceFinding` | `compliance_finding` | Incumplimiento de reglas CERT/MISRA u otros estándares. |
| `SecretFinding` | `secret_finding` | Hallazgo de secreto, sin valor sensible. |
| `FuzzingResult` | `fuzzing_result` | Resultado agregado por harness. |
| `FuzzingCrash` | `fuzzing_crash` | Crash asociado a una campaña de fuzzing. |
| `FirmwareAnalysisResult` | `firmware_analysis_result` | Resumen de análisis firmware. |
| `HardeningResult` | `hardening_result` | Resultado de hardening binario. |

### 5.5. Repositorios

| Fichero | Responsabilidad |
| --- | --- |
| `component_repository.py` | Inventario de componentes, filtros por rol, revisión, inclusión y severidad. |
| `cve_monitor_repository.py` | Comparación y consulta de ejecuciones de monitorización CVE. |
| `execution_repository.py` | Detalle de ejecuciones, herramientas y artefactos. |
| `finding_metrics.py` | Métricas de delta entre fingerprints actuales, previos e históricos. |
| `finding_triage_repository.py` | Lectura y actualización de estados revisados. |
| `fuzzing_repository.py` | Resúmenes, tendencias, campañas y crashes de fuzzing. |
| `hardening_repository.py` | Agregación de controles binarios y resultados paginados. |
| `manual_component_repository.py` | CRUD y exportación de componentes manuales. |
| `overview_repository.py` | Resumen ejecutivo de ejecución y conteos transversales. |
| `project_repository.py` | Listado, detalle y ejecuciones asociadas a proyectos. |
| `sca_deterministic_assessment_repository.py` | Evaluaciones SCA por proyecto, fingerprint, bundle, contexto y versión de reglas. |
| `sast_repository.py` | Listados, filtros, historial y triaje de hallazgos SAST. |
| `sast_analytics_repository.py` | Agregaciones SAST: severidad, CWE, rutas y tendencias. |
| `sca_repository.py` | Listados, filtros, detalle, historial y triaje de hallazgos SCA. |
| `sca_analytics_repository.py` | Agregaciones SCA: severidad, componentes, fix y tendencias. |
| `secret_repository.py` | Métricas, listados, historial y triaje de secretos. |
| `security_control_manual_assessment_repository.py` | Persistencia y validación de evaluaciones manuales. |
| `security_control_repository.py` | Construcción de auditoría combinando catálogo, evidencias y overrides. |

### 5.6. Esquemas Pydantic

| Fichero | Contrato |
| --- | --- |
| `schemas/ai.py` | Contratos estructurados de mitigación SAST. |
| `schemas/sca_assessment.py` | Contrato de la evaluación SCA determinista y explicable. |
| `schemas/common.py` | Modelo base ORM y paginación genérica. |
| `schemas/component.py` | Componentes, inventario enriquecido y vulnerabilidades por componente. |
| `schemas/cve_monitor.py` | Monitorización CVE y ejecución comparada. |
| `schemas/execution.py` | Ejecuciones, tool runs, artefactos y bundles. |
| `schemas/fuzzing.py` | Campañas, crashes, métricas y filtros. |
| `schemas/hardening.py` | Resultados y resumen de hardening. |
| `schemas/manual_component.py` | Payloads CRUD y exportación CycloneDX manual. |
| `schemas/overview.py` | Resumen ejecutivo de ejecución. |
| `schemas/project.py` | Proyecto y plataforma. |
| `schemas/sast.py` | Hallazgos, ubicaciones, triaje, historial y métricas SAST. |
| `schemas/sca.py` | Vulnerabilidades, hallazgos, triaje, historial y métricas SCA. |
| `schemas/secrets.py` | Hallazgos de secretos, triaje, historial y métricas. |
| `schemas/security_controls.py` | Auditoría, controles, criterios, evidencias y overrides. |

### 5.7. Reportes

| Fichero | Función |
| --- | --- |
| `reports/common.py` | Utilidades compartidas de renderizado, fechas, plantillas y PDF. |
| `reports/sca_report.py` | Contexto, ordenación y nombre de fichero para reporte SCA. |
| `reports/sast_report.py` | Contexto, CWE, ubicaciones y nombre de fichero para reporte SAST. |
| `reports/cve_monitor_report.py` | Reporte de monitorización CVE por proyecto. |
| `reports/security_control_audit_report.py` | Reporte de auditoría de controles de seguridad. |
| `reports/templates/*.html.j2` | Plantillas HTML usadas como fuente de los PDFs. |
| `reports/static/*` | Estilos e imágenes corporativas para reportes. |

### 5.8. Controles de seguridad

| Fichero | Función |
| --- | --- |
| `security_controls/catalog.py` | Catálogo de controles, categorías, pesos, estados y frameworks. |
| `security_controls/assessment.py` | Construye la auditoría final, puntuación, resumen ejecutivo y puntos de atención. |
| `security_controls/evaluators/base.py` | Tipos base para resultados de evaluación automática. |
| `security_controls/evaluators/evidence.py` | Carga de evidencias persistidas para evaluadores. |
| `security_controls/evaluators/automatic.py` | Evaluadores automáticos y semiautomáticos basados en resultados técnicos. |

## 6. Frontend

### 6.1. Responsabilidad

El frontend es una aplicación React de una sola página. Usa hash routing, clientes API tipados, datos fallback opcionales y módulos CSS por componente. La experiencia se organiza por dominios de seguridad: overview, SAST, secretos, SBOM, SCA, fuzzing, hardening, CVE monitor y auditoría.

### 6.2. Núcleo de aplicación

| Fichero | Responsabilidad |
| --- | --- |
| `main.tsx` | Monta React en el DOM. |
| `App.tsx` | Selecciona la página activa según la ruta y mantiene navegación cruzada entre dominios. |
| `routes.ts` | Traduce hashes de URL a rutas internas y viceversa. |
| `vite-env.d.ts` | Tipos de entorno Vite. |

### 6.3. Servicios y hooks globales

| Fichero | Responsabilidad |
| --- | --- |
| `services/apiClient.ts` | Cliente HTTP genérico, query params, descargas PDF y errores de API. |
| `services/devsecopsApi.ts` | Cliente tipado por dominio con fallback opcional. |
| `hooks/useApiQuery.ts` | Patrón común de consulta asíncrona con estado de carga y error. |
| `hooks/useHashRoute.ts` | Estado reactivo de navegación basada en hash. |
| `data/fallbackData.ts` | Datos de respaldo para navegación offline o sin backend. |

### 6.4. Tipos de dominio

| Fichero | Contrato |
| --- | --- |
| `types/api.ts` | Reexportación agregada de tipos de API. |
| `types/common.ts` | `UUID` y `Page<T>`. |
| `types/component.ts` | Componentes, inventario, filtros y componentes manuales. |
| `types/cveMonitor.ts` | Monitorización CVE. |
| `types/execution.ts` | Ejecuciones, estados, bundles y resumen. |
| `types/fuzzing.ts` | Resultados, crashes, métricas y filtros de fuzzing. |
| `types/hardening.ts` | Resultados y filtros de hardening. |
| `types/project.ts` | Proyecto y tipo de plataforma. |
| `types/sast.ts` | Hallazgos, filtros, historial y métricas SAST. |
| `types/sca.ts` | Vulnerabilidades, hallazgos, evaluación determinista, filtros, historial y métricas SCA. |
| `types/secrets.ts` | Hallazgos, filtros, historial y métricas de secretos. |
| `types/securityControls.ts` | Auditoría, controles, estados y evaluaciones manuales. |

### 6.5. Componentes compartidos

| Ruta | Componentes | Uso |
| --- | --- | --- |
| `components/layout` | `AppShell`, `AppHeader`, `Sidebar`, `DetailHeader`, `DetailLayout` | Estructura principal, navegación y encabezados de dominio. |
| `components/ui` | `MetricCard`, `SeverityPill`, `StatusPill`, `InfoTooltip`, `EmptyState` | Elementos visuales reutilizables. |
| `components/charts` | `BarList`, `ComplianceBarList`, `DonutMetric`, `MetricTrendChart`, `RadarScoreChart`, `SeverityBar`, `Sparkline`, `StackedArea` | Visualizaciones SVG/HTML simples sin dependencia externa de gráficos. |
| `components/drawer` | `Drawer` | Panel lateral reutilizable para detalle de hallazgos y componentes. |
| `features/ai` | `AiEmptyState`, `AiGeneratedNotice`, `AiGenerationMetadata` | Presentación común de contenido generado localmente. |
| `components/filters` | `FilterPanel`, campos y botón de limpieza | Filtros de listas y tablas. |

### 6.6. Features

| Feature | Ficheros principales | Responsabilidad |
| --- | --- | --- |
| Overview | `features/overview/*` | Vista ejecutiva, totales, capacidades, tendencias y navegación a dominios. |
| SAST | `features/sast/*` | Dashboard, filtros, tabla, historial, evidencias y drawer de hallazgo SAST. |
| SCA | `features/sca/*` | Panel, filtros, tabla, historial, drawer y evaluación determinista de vulnerabilidades. |
| Secret Detection | `features/secret-detection/*` | Métricas, filtros, tabla, historial y drawer de secretos. |
| SBOM | `features/sbom/*` | Inventario de componentes, revisión, componentes manuales y navegación a SCA. |
| Fuzzing | `features/fuzzing/*` | Campañas, cobertura, crashes, riesgo y drawer de resultados. |
| Hardening | `features/hardening/*` | Resumen de controles binarios y tabla de resultados. |
| CVE Monitor | `features/cve-monitor/*` | Monitorización CVE, comparación de ejecuciones y descarga de reporte. |
| Security Audit | `features/security-audit/*` | Auditoría de controles, overrides manuales, puntuación y exportación. |
| Executions | `features/executions/*` | Selección de proyecto y ejecución activa. |

### 6.7. Utilidades y dominio UI

| Fichero | Función |
| --- | --- |
| `domain/findingStatus.ts` | Etiquetas normalizadas de estados de hallazgo. |
| `domain/findingMetricsKpis.tsx` | Construcción de KPIs de hallazgos corregidos. |
| `utils/format.ts` | Formato de números, fechas, duraciones, SHA y rutas. |
| `utils/severity.ts` | Normalización, orden y etiquetas de severidad. |

### 6.8. Estilos

| Ruta | Función |
| --- | --- |
| `styles/tokens.css` | Variables globales de color, espaciado, tipografía y superficie. |
| `styles/base.css` | Estilos base de documento y elementos comunes. |
| `*.module.css` | Estilos encapsulados por componente o feature. |

## 7. Automatización, infraestructura y scripts

| Ruta | Responsabilidad |
| --- | --- |
| `ci/Jenkinsfile` | Pipeline de construcción CI. |
| `ci/scripts/build-backend.sh` | Construcción del contenedor backend. |
| `ci/scripts/build-frontend.sh` | Construcción del contenedor frontend. |
| `ci/scripts/build-ingestor.sh` | Construcción del contenedor ingestor. |
| `infra/docker-compose.yml` | Composición base de servicios. |
| `infra/docker-compose.dev.yml` | Sobrescritura para desarrollo local. |
| `infra/docker-compose.offline.yml` | Sobrescritura para ejecución air-gapped. |
| `infra/mirrors/*` | Configuración de mirrors internos de pip, npm y Docker. |
| `scripts/offline/cache-docker-images.sh` | Precarga de imágenes Docker. |
| `scripts/offline/cache-npm-deps.sh` | Precarga de dependencias npm. |
| `scripts/offline/cache-pip-deps.sh` | Precarga de dependencias Python. |
| `scripts/catalog/export-manual-manifest.py` | Exportación de manifiesto manual CycloneDX. |
| `scripts/ci/generate-etl-metadata.py` | Generación del contrato de metadatos para ETL. |
| `scripts/ci/persist-devsecops-artifacts.sh` | Persistencia atómica de snapshots de CI. |
| `scripts/integration/run-devsecops-ingest-container.sh` | Ejecución endurecida del ingestor efímero. |
| `scripts/integration/notify-devsecops.py` | Notificación de finalización de jobs Jenkins. |
| `scripts/monitoring/import-vuln-bundle.sh` | Importación verificada de inteligencia de vulnerabilidades. |
| `scripts/monitoring/prepare-devsecops-monitoring-reanalysis.sh` | Reanálisis Grype y preparación del ETL offline. |
| `scripts/monitoring/cleanup-monitoring-retention.sh` | Retención de bundles y resultados de monitorización. |
| `scripts/offline/verify-offline.sh` | Verificación de artefactos requeridos para entorno aislado. |

## 8. Pruebas

| Área | Ruta | Cobertura principal |
| --- | --- | --- |
| Ingestor | `ingestor/tests` | Parsers, normalización, persistencia, CLI smoke, bundles y fixtures mínimos. |
| Backend | `backend/app/tests` | Repositorios, reportes, OpenAPI, configuración, healthcheck y controles de seguridad. |
| Frontend | `frontend/tests/unit` | Selectores y lógica de dominio TypeScript. |

Las pruebas del ingestor usan fixtures mínimos en `ingestor/tests/fixtures/results_min` para representar salidas reales reducidas de herramientas.

## 9. Contratos críticos

### 9.1. Identidad y deduplicación

| Entidad | Criterio |
| --- | --- |
| Vulnerabilidad | Par `source` + `vulnerability_id`. |
| Componente | Identidad derivada de PURL, CPE o nombre/versión normalizados. |
| Hallazgo SAST | Fingerprint de herramienta o fingerprint calculado. |
| Hallazgo SCA | Fingerprint por componente, vulnerabilidad y fase de detección. |
| Triaje | Tipo de hallazgo + fingerprint + proyecto. |
| Componente manual | Hash de identidad por proyecto. |

### 9.2. Estados relevantes

| Categoría | Valores principales |
| --- | --- |
| Ejecución | `queued`, `running`, `success`, `failed`, `unstable`, `skipped`, `canceled`, `timeout`. |
| Hallazgo | `new`, `unreviewed`, `confirmed`, `false_positive`, `accepted_risk`, `fixed`. |
| Severidad | `critical`, `high`, `medium`, `low`, `info`, `negligible`, `unknown`. |
| Revisión de componente | `auto_accepted`, `needs_review`, `reviewed`, `rejected`. |
| Control de seguridad | `fulfilled`, `partial`, `not_fulfilled`, `not_evaluated`, `not_applicable`. |

## 10. Reglas de evolución

### 10.1. Añadir una nueva herramienta de ingesta

1. Crear un parser en `ingestor/src/ingestor/parsers`.
2. Devolver dataclasses normalizadas ya existentes siempre que sea posible.
3. Registrar una clave estable en `tool_catalog.py`.
4. Integrar detección y parsing en `orchestrator.py`.
5. Reutilizar loaders existentes si la tabla destino ya existe.
6. Añadir pruebas unitarias del parser y una prueba de orquestación.

### 10.2. Añadir un nuevo endpoint

1. Definir o ampliar un esquema en `backend/app/schemas`.
2. Implementar la consulta en un repositorio.
3. Crear el endpoint en `backend/app/api/v1/endpoints`.
4. Registrar el router en `backend/app/api/v1/router.py` si es un dominio nuevo.
5. Añadir prueba de repositorio y, si procede, prueba de OpenAPI.
6. Exponer la función tipada en `frontend/src/services/devsecopsApi.ts`.

### 10.3. Añadir una nueva pantalla de frontend

1. Crear tipos si el backend expone un contrato nuevo.
2. Añadir función de cliente API.
3. Crear hook de datos en `features/<dominio>/hooks`.
4. Crear selectores puros en `features/<dominio>/lib` para cálculos reutilizables.
5. Crear componentes visuales y estilos modulares.
6. Registrar ruta en `routes.ts`, navegación en `Sidebar` y renderizado en `App.tsx`.

## 11. Glosario

| Término | Significado |
| --- | --- |
| SAST | Análisis estático de seguridad del código fuente. |
| SCA | Análisis de composición de software y vulnerabilidades en dependencias. |
| SBOM | Inventario formal de componentes de software. |
| VEX | Documento que expresa explotabilidad o aplicabilidad de vulnerabilidades en un producto. |
| Triaje | Revisión y clasificación manual de un hallazgo. |
| Tool run | Ejecución lógica de una herramienta dentro de una ejecución de análisis. |
| Artifact | Fichero producido o consumido por una herramienta y referenciado por hash/ruta. |
| Air-gapped | Entorno sin acceso saliente a Internet. |

