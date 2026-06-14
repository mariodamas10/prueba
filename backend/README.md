# DevSecOps Visualization Backend

API FastAPI para consultar resultados y operar la plataforma. No crea el
esquema: PostgreSQL se inicializa desde `infra/`.

## Ejecucion soportada

El backend se ejecuta como parte de Docker Compose, detras del Nginx del
frontend. PostgreSQL y FastAPI no publican puertos al host.

```bash
cd infra
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

La configuracion usa variables separadas y secretos montados como archivos:

```env
DEVSECOPS_DB_HOST=postgres
DEVSECOPS_DB_PORT=5432
DEVSECOPS_DB_NAME=cipherbit
DEVSECOPS_DB_USER=cipherbit_backend
DEVSECOPS_DB_PASSWORD_FILE=/run/secrets/backend_db_password
JENKINS_API_TOKEN_FILE=/run/secrets/jenkins_api_token
JENKINS_WEBHOOK_TOKEN_FILE=/run/secrets/jenkins_webhook_token
GITLAB_ENABLED=true
GITLAB_BASE_URL=https://gitlab.internal
GITLAB_PROJECT_ID=group/project
GITLAB_ACCESS_TOKEN_FILE=/run/secrets/gitlab_access_token
```

No se admiten DSN ni tokens directos en variables de entorno. La imagen de
produccion desactiva OpenAPI y Swagger; `docker-compose.dev.yml` los habilita.
CORS no se usa porque navegador, frontend y API comparten origen mediante
Nginx.

## Permisos

`cipherbit_backend` puede leer el modelo y modificar solamente:

- `manual_component`
- `finding_triage`
- `security_control_manual_assessment`
- `ai_recommendation` mediante inserciones append-only
- `ai_triage_assessment` mediante inserciones append-only versionadas por
  fingerprint, contexto, bundle, modelo y prompt

No conoce la clave del propietario ni la del ingestor.

## GitLab

La integración es obligatoria en el despliegue Compose. Crea y reutiliza issues
para hallazgos SCA `critical` y `high`, y recupera el código del commit
analizado para evidencias SAST.

Para las recomendaciones IA, el backend analiza en memoria el fichero
recuperado mediante Tree-sitter y selecciona la función C/C++ que contiene la
línea afectada. El modelo recibe únicamente esa función, limitada por
`AI_MAX_SOURCE_CHARS`. Si no puede obtenerse con seguridad, se utiliza una
ventana de líneas con el mismo límite. El analizador no compila ni ejecuta el
código y Ollama no recibe acceso a GitLab, al repositorio ni a sus secretos.

`AI_MAX_SOURCE_FILE_BYTES` limita el tamaño del fichero aceptado por el
analizador sintáctico. Las gramáticas C/C++ están fijadas como dependencias de
la imagen del backend y no se descargan en tiempo de ejecución.

El triaje asistido SCA usa campos normalizados, todos los `matchDetails`
relevantes de Grype y las configuraciones completas recuperadas del índice NVD
del bundle asociado a la ejecución. No envía SBOM, artefactos ni informes
completos. Cada generación guarda el contexto exacto, bundle, modelo y prompt;
solo se reutiliza cuando esa identidad completa coincide. Nunca modifica
`finding_triage`.

### Triaje SCA verificable v4

Antes de invocar Ollama, el backend compara semanticamente el CPE 2.3, evalua
los limites de version numericos y resuelve los arboles NVD con logica
trivaluada para `AND`, `OR` y `negate`. Las condiciones ambientales que el
inventario no puede demostrar permanecen como indeterminadas.

El resultado se incorpora a `deterministic_applicability` y es vinculante para
la clasificacion. Ollama explica hechos, limites y comprobaciones, pero no
recalcula CPE, rangos ni configuraciones NVD. Las respuestas contradictorias,
las filtraciones de identificadores internos y las comprobaciones vagas se
rechazan; solo se permite una regeneracion correctiva.

El contrato usa `context_schema_version=4` y
`AI_TRIAGE_PROMPT_VERSION=sca-nvd-v4`. No necesita una migracion adicional:
el calculo se persiste en `ai_triage_assessment.context_snapshot`. Las
evaluaciones anteriores conservan su historial y no se reutilizan cuando
cambian el prompt o el hash del contexto.

Endpoints iniciales:

- `GET /api/v1/executions/findings/sca/{finding_id}/ai-triage`
- `POST /api/v1/executions/findings/sca/{finding_id}/ai-triage`

Las evidencias principales persistidas en `artifact.evidence` se publican
mediante un catálogo explícito por técnica:

- `GET /api/v1/executions/{execution_id}/evidence?technique={technique}`
- `GET /api/v1/executions/{execution_id}/evidence/{artifact_id}?technique={technique}`

El catálogo limita la descarga a informes imprescindibles de SCA, SAST, SBOM,
Hardening y Monitor CVE. No expone rutas internas ni artefactos
auxiliares, binarios, comprimidos o resultados operativos de Fuzzing.

El backend rechaza una configuración habilitada sin URL, proyecto o token.
Usa preferiblemente un Project Access Token con rol `Reporter` o superior y
scope `api`. No necesita `write_repository`.
Comprueba el acceso de lectura con:

```bash
docker compose exec backend python -m app.verify_gitlab
```

## Tests

```bash
cd backend
pytest
```
