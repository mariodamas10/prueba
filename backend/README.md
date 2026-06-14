# DevSecOps Visualization Backend

API FastAPI para consultar resultados y operar la plataforma. No crea el
esquema: PostgreSQL se inicializa desde `infra/`.

## Ejecución soportada

El backend se ejecuta como parte de Docker Compose, detrás del Nginx del
frontend. PostgreSQL y FastAPI no publican puertos al host.

```bash
cd infra
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

La configuración usa variables separadas y secretos montados como archivos:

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
producción desactiva OpenAPI y Swagger; `docker-compose.dev.yml` los habilita.
CORS no se usa porque navegador, frontend y API comparten origen mediante
Nginx.

## Permisos

`cipherbit_backend` puede leer el modelo y modificar solamente:

- `manual_component`
- `finding_triage`
- `security_control_manual_assessment`
- `ai_recommendation` mediante inserciones append-only
- `sca_deterministic_assessment` mediante inserciones append-only versionadas por
  fingerprint, contexto, bundle y versión de reglas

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

La evaluación SCA utiliza campos normalizados y las configuraciones recuperadas
del índice NVD local asociado a la ejecución. No envía datos a Ollama ni procesa
SBOM, artefactos o informes completos. Cada resultado guarda el contexto exacto,
el bundle y la versión de reglas; solo se reutiliza cuando esa identidad coincide.
Nunca modifica `finding_triage`.

### Evaluación SCA determinista

El backend compara semánticamente el CPE 2.3, evalúa los límites de versión y
resuelve los árboles NVD con lógica trivaluada para `AND`, `OR` y `negate`.
Las condiciones ambientales que el inventario no puede demostrar permanecen
como indeterminadas.

Un motor de reglas transforma la aplicabilidad en probable verdadero positivo,
probable falso positivo o revisión manual. Un falso positivo exige una
incompatibilidad demostrada con contexto completo. Las explicaciones,
limitaciones y comprobaciones se generan mediante plantillas controladas.

El contrato usa `context_schema_version=1` y reglas
`sca-deterministic-v1`. El cálculo se persiste en
`sca_deterministic_assessment`. La migración 008 archiva las evaluaciones
generativas anteriores y las excluye del flujo activo.

Endpoint:

- `GET /api/v1/executions/findings/sca/{finding_id}/deterministic-assessment`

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
