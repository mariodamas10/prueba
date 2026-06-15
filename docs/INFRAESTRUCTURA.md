# Infraestructura de la Plataforma Cipherbit AppSec

## 1. Objetivo y alcance

La infraestructura despliega la plataforma **Cipherbit AppSec**: un sistema de visualización y triaje de resultados de herramientas DevSecOps (SAST, SCA, fuzzing, firmware, cumplimiento y secretos) orientado a entornos con restricciones de conectividad.

Los componentes permanentes gestionados por esta infraestructura son: base de datos PostgreSQL, backend FastAPI y frontend Nginx. El ingestor es efímero (véase §13). La IA local con Ollama es opcional.

Quedan fuera del alcance de esta infraestructura: las herramientas de análisis (Coverity, EMBA, Grype, etc.), el servidor Jenkins, la instancia GitLab interna, el registry Docker interno y los mirrors de paquetes. Estos sistemas son prerequisitos operativos que deben existir previamente.

El objetivo del entorno aislado (*air gap*: entorno sin conectividad a Internet) es ejecutar la plataforma con imágenes y datos pre-cargados, sin necesidad de acceso a registries externos, PyPI, npm ni NVD en línea.

> Fuente: `infra/docker-compose.yml`, `infra/README.md`

---

## 2. Contexto de infraestructura

| Elemento | Descripción | Obligatorio |
|---|---|---|
| **Equipo corporativo de preparación** | Equipo con Docker Linux y acceso a Internet o mirrors corporativos. Construye y exporta las imágenes finales de la release. | Sí |
| **Infraestructura Citrix** | Proporciona acceso de red desde los puestos corporativos hacia la VM de la PoC. Debe limitar el puerto publicado a las subredes autorizadas. | Sí (PoC Citrix) |
| **VM de la PoC** | Ubuntu/Debian con Docker Compose. Ejecuta frontend, backend y PostgreSQL a partir de imágenes previamente construidas. | Sí (PoC Citrix) |
| **Host de desarrollo conectado** | Ubuntu/Debian con Docker. Se utiliza para desarrollo, pruebas, descarga de modelos Ollama y generación de bundles. | Solo desarrollo |
| **Host frontera** | Máquina con acceso a Internet usada exclusivamente para generar el bundle de inteligencia de vulnerabilidades (NVD + Grype). Puede coincidir con el host de desarrollo. | Si se usa NVD offline |
| **Canal de transferencia manual** | Medio físico verificado (USB, disco cifrado) con checksums SHA-256 y firma GPG para trasladar imágenes, bundles y modelos desde la máquina conectada al host aislado. | Sí (en air gap) |
| **Host aislado** | Ubuntu/Debian sin conectividad externa. Ejecuta la plataforma usando solo artefactos pre-cargados. Puede coincidir con la VM de la PoC si esta no tiene salida a Internet. | Sí (en air gap) |
| **Jenkins** | Servidor CI interno que orquesta pipelines de análisis, persiste artefactos y lanza el contenedor ingestor efímero. | Sí |
| **Agentes Jenkins** | Ejecutan sobre el host con UID/GID `101:103` por convención. Deben poder escribir en `/opt/devsecops-lab/artifacts` y `/opt/devsecops-lab/monitoring`. | Sí |
| **GitLab interno** | Repositorio del proyecto analizado. El backend lo usa para obtener código fuente de hallazgos SAST y crear incidencias. | Sí (si `GITLAB_ENABLED=true`) |
| **Registry Docker interno** | `registry.internal:5000` — almacena imágenes construidas por Jenkins para despliegue offline. | Sí (en air gap) |
| **Mirror PyPI** | `http://pypi.internal/simple/` — requerido por los builds de imágenes en air gap. | Sí (en air gap) |
| **Mirror npm** | `http://npm.internal/` — requerido por el build de frontend en air gap. | Sí (en air gap) |

> Fuente: `infra/.env.example`, `infra/README.md`, `docs/OFFLINE-SETUP.md`, `scripts/offline/verify-offline.sh`

---

## 3. Arquitectura general

### Diagrama

```mermaid
graph TB
    subgraph Internet["Internet (solo en desarrollo/frontera)"]
        NVD["NVD JSON 2.0 Feeds"]
        GrypeSrc["Grype DB upstream"]
        DockerHub["Docker Hub / PyPI / npm"]
    end

    subgraph Frontier["Host frontera (conectado)"]
        BuildBundle["build-vuln-bundle.sh"]
    end

    subgraph Connected["Host de desarrollo (conectado)"]
        BuildImages["Construcción de imágenes\n(docker build)"]
        OllamaPull["Descarga modelo Ollama\n(ai.dev.yml)"]
    end

    subgraph Transfer["Transferencia manual verificada\n(SHA-256 + GPG)"]
        Bundle["vuln-intel-bundle-*.tar.gz\n+ .sha256 + .asc"]
        Images["imágenes .tar\n+ digests"]
        Models["ollama-models.tgz\n+ .sha256"]
    end

    subgraph AirGap["Host aislado"]
        subgraph Compose["Cipherbit AppSec — Stack Docker Compose"]
            Browser["Navegador del analista"]
            Frontend["frontend\nnginx:alpine\n127.0.0.1:3000→:8080\nred: application"]
            Backend["backend\npython:3.11-slim\n:8000 (interno)\nredes: application, database, jenkins_api, [ai]"]
            Postgres["postgres\npostgres:16-alpine\n:5432 (interno)\nredes: database, ingestion"]
            Ollama["ollama (opcional)\nollama/ollama\nsin puerto publicado\nred: ai (interna)"]
        end

        subgraph Ephemeral["Contenedor efímero (lanzado por Jenkins)"]
            Ingestor["ingestor\npython:3.11-slim\nred: cipherbit_ingestion"]
        end

        subgraph Jenkins["Jenkins (externo al Compose)"]
            JenkinsServer["Servidor Jenkins\nhost.docker.internal:8080"]
            JenkinsAgent["Agente Jenkins\nUID 101:103"]
        end

        subgraph Storage["Almacenamiento del host"]
            LabImports["/opt/devsecops-lab/imports\n(nvd-context.sqlite - solo lectura)"]
            LabArtifacts["/opt/devsecops-lab/artifacts\n(resultados CI)"]
            LabMonitoring["/opt/devsecops-lab/monitoring\n(reanálisis)"]
            LabVulnDbs["/opt/devsecops-lab/vuln-dbs\n(Grype DB activa)"]
            PgVolume["volumen postgres_data"]
            OllamaVolume["volumen ollama_models"]
        end
    end

    NVD --> BuildBundle
    GrypeSrc --> BuildBundle
    DockerHub --> BuildImages
    DockerHub --> OllamaPull
    BuildBundle --> Bundle
    BuildImages --> Images
    OllamaPull --> Models

    Bundle --> Transfer
    Images --> Transfer
    Models --> Transfer

    Transfer --> AirGap

    Browser -->|"HTTP :3000"| Frontend
    Frontend -->|"proxy /api/ → :8000\nred: application"| Backend
    Backend -->|"psycopg :5432\nred: database"| Postgres
    Ingestor -->|"psycopg :5432\nred: ingestion"| Postgres
    Backend -->|"HTTP :11434\nred: ai (interna)"| Ollama
    JenkinsAgent -->|"lanza docker run\nred: cipherbit_ingestion"| Ingestor
    JenkinsServer -->|"webhook POST /api/v1/...\nred: jenkins_api (interna)"| Backend
    Backend -->|"HTTP\nred: jenkins_api"| JenkinsServer

    Postgres --- PgVolume
    Ollama --- OllamaVolume
    Backend -->|":ro"| LabImports
    Ingestor --> LabArtifacts
    Ingestor --> LabMonitoring
    JenkinsAgent --> LabArtifacts
    JenkinsAgent --> LabMonitoring
    JenkinsAgent --> LabVulnDbs
```

### Flujo de comunicaciones

1. El navegador contacta únicamente con Nginx (`127.0.0.1:3000`). Nginx sirve los estáticos y reenvía `/api/` al backend.
2. Nginx y el backend comparten la red `application`. Ningún otro componente pertenece a ella.
3. El backend conecta a PostgreSQL a través de la red interna `database`. Esta red es interna y no tiene salida al host.
4. El ingestor efímero se conecta a PostgreSQL a través de la red interna `ingestion`. El backend no pertenece a `ingestion`.
5. Jenkins contacta al backend mediante la red interna `jenkins_api` para webhooks y consultas de estado.
6. Si Ollama está habilitado, el backend lo contacta a través de la red interna `ai`. Ollama no tiene puertos publicados.
7. El bundle de vulnerabilidades llega al host aislado por transferencia manual; `import-vuln-bundle.sh` lo verifica e instala en `/opt/devsecops-lab/imports`.

### Fronteras de confianza

- Solo el puerto `3000` (configurable) del frontend se publica, vinculado por defecto a `127.0.0.1`.
- PostgreSQL, backend, Ollama y la red Jenkins no son accesibles desde fuera del host Docker.
- Los secretos solo existen como ficheros en `infra/secrets/`, nunca como variables de entorno en texto plano.

> Fuente: `infra/docker-compose.yml`, `frontend/nginx.conf`, `infra/docker-compose.ai.yml`

---

## 4. Inventario de componentes

| Componente | Función | Imagen base | Persistencia | Puertos publicados | Redes | Usuario contenedor | Obligatorio |
|---|---|---|---|---|---|---|---|
| `postgres` | Base de datos relacional | `postgres:16-alpine` | `postgres_data` (volumen) | Ninguno (solo en dev) | `database`, `ingestion` | `postgres` (UID resuelto en runtime) | Sí |
| `backend` | API FastAPI; lógica de triaje, integración Jenkins/GitLab, evaluación SCA determinista, recomendaciones SAST | `python:3.11-slim` | Ninguna (stateless) | Ninguno | `application`, `database`, `jenkins_api`, `ai` (opcional) | UID `10001` | Sí |
| `frontend` | SPA React servida por Nginx; proxy `/api/` al backend | `node:20-alpine` + `nginx:alpine` | Ninguna | `127.0.0.1:3000→8080` | `application` | `nginx` | Sí |
| `ollama` | Servidor de inferencia local para recomendaciones SAST | `ollama/ollama` | `ollama_models` (volumen) | Ninguno | `ai` | root (imagen base) | No |
| Ingestor (efímero) | Normaliza y persiste resultados de herramientas en PostgreSQL; se lanza y elimina por Jenkins | `python:3.11-slim` | Ninguna | Ninguno | `cipherbit_ingestion` | UID del agente Jenkins | Sí (cuando hay análisis) |
| Jenkins | Orquestador CI (externo al Compose) | — | — | `:8080` (externo) | `jenkins_api`, `ingestion` (desde agente) | UID `101:103` (agente) | Sí |
| GitLab interno | Repositorio del proyecto analizado; fuente de código SAST e issues | — | — | — | Alcanzable desde backend | — | Sí (si habilitado) |

> Fuente: `infra/docker-compose.yml`, `infra/docker-compose.ai.yml`, `infra/README.md`

---

## 5. Redes y comunicaciones

| Red Compose | Nombre efectivo (prefijo `cipherbit`) | Tipo | Conecta | Bloquea |
|---|---|---|---|---|
| `application` | `cipherbit_application` | bridge | frontend ↔ backend | Acceso directo al host desde contenedores no listados |
| `database` | `cipherbit_database` | bridge, **internal** | backend ↔ postgres | Todo tráfico saliente al host y a Internet |
| `ingestion` | `cipherbit_ingestion` | bridge, **internal** | postgres ↔ ingestor (efímero) | Todo tráfico saliente; el ingestor no puede alcanzar al backend |
| `jenkins_api` | `cipherbit_jenkins_api` | bridge, **internal** | backend ↔ Jenkins (via `host.docker.internal`) | Acceso directo desde otros servicios |
| `ai` | `cipherbit_ai` | bridge, **internal** | backend ↔ ollama | Salida a Internet desde Ollama |
| `postgres_dev_access` | `cipherbit_postgres_dev_access` | bridge (solo dev) | postgres → host (puerto 5432) | No aplica; solo en `docker-compose.dev.yml` |
| `ai_model_download` | `cipherbit_ai_model_download` | bridge (solo dev) | ollama → Internet | No aplica; solo en `docker-compose.ai.dev.yml` para descargar modelos |

Las redes marcadas como `internal: true` impiden que los contenedores conectados exclusivamente a ellas tengan salida a Internet o al host. PostgreSQL publica su puerto solo cuando se incluye `docker-compose.dev.yml`, que añade además la red `postgres_dev_access` sin la cual Docker no puede publicar puertos de contenedores solo en redes internas.

> Fuente: `infra/docker-compose.yml`, `infra/docker-compose.dev.yml`, `infra/docker-compose.ai.yml`, `infra/docker-compose.ai.dev.yml`

---

## 6. Persistencia y sistema de archivos

### Volúmenes Docker

| Volumen | Servicio | Contenido | Ciclo de vida |
|---|---|---|---|
| `cipherbit_postgres_data` | `postgres` | Datos de la base de datos | Persistente; se crea al primer arranque |
| `cipherbit_ollama_models` | `ollama` | Modelos descargados | Persistente; se crea con `docker volume create` o al primer arranque con IA |

### Directorios del host

```
/opt/devsecops-lab/
├── imports/                        # Bundles importados (nvd-context.sqlite). Solo lectura para el backend.
│   └── vuln-intel-bundle-*/        # Directorio inmutable por bundle
│       ├── nvd/
│       │   └── nvd-context.sqlite
│       ├── grype/
│       ├── manifest.json
│       ├── import-record.json
│       ├── SHA256SUMS
│       └── SHA256SUMS.asc
├── vuln-dbs/                       # Symlinks al bundle activo (gestionados por import-vuln-bundle.sh)
│   ├── current -> imports/vuln-intel-bundle-<TIMESTAMP>/
│   ├── grype -> current/grype
│   ├── nvd -> current/nvd
│   ├── current-bundle-manifest.json
│   └── current-grype-db-status.json
├── artifacts/                      # Snapshots de builds CI por proyecto
│   └── <PROJECT>/<BUILD_NUMBER>/
│       ├── raw/results/
│       └── metadata/
├── monitoring/                     # Reanálisis offline por proyecto
│   └── <PROJECT>/runs/<BUILD_NUMBER>/
│       ├── etl/
│       └── metadata/
├── incoming-vuln-bundles/          # Bundles recibidos antes de importar (retención por cleanup)
└── platform/
    └── devsecops_platform/         # Checkout versionado de la plataforma (scripts operativos)
        └── scripts/
```

### Montajes relevantes

| Servicio | Ruta contenedor | Ruta host | Modo |
|---|---|---|---|
| `postgres` | `/docker-entrypoint-initdb.d/001-schema.sql` | `ingestor/docs/bbdd/schema_v45.sql` | `ro` |
| `postgres` | `/docker-entrypoint-initdb.d/002-create-app-role.sh` | `infra/postgres/init/002-create-app-role.sh` | `ro` |
| `backend` | `/opt/devsecops-lab/imports` | `${DEVSECOPS_LAB_ROOT:-/opt/devsecops-lab}/imports` | `ro` |
| Ingestor (efímero, CI) | `/opt/devsecops-lab/artifacts` | `${LAB}/artifacts` | `ro` |
| Ingestor (efímero, monitoring) | `/opt/devsecops-lab/monitoring/<PROJECT>/runs/<BUILD>` | ruta correspondiente en host | rw |
| Ingestor (efímero) | `/run/secrets/ingestor_db_password` | fichero de contraseña | `ro` |
| `backend` (dev) | `/app/app` | `backend/app/` | `ro` (hot-reload) |
| `frontend` (dev) | `/app/src`, `/app/public`, `/app/index.html` | fuentes del frontend | `ro` |

> Fuente: `infra/docker-compose.yml`, `scripts/integration/run-devsecops-ingest-container.sh`, `scripts/monitoring/import-vuln-bundle.sh`

---

## 7. Secretos y roles

### Ficheros de secretos

Los seis ficheros residen en `infra/secrets/` y están excluidos de Git. El directorio y cada fichero deben existir antes del primer arranque:

| Fichero | Consumidores | Contenido |
|---|---|---|
| `postgres_owner_password.txt` | PostgreSQL (init) | Contraseña del rol propietario `cipherbit_owner` |
| `backend_db_password.txt` | PostgreSQL (init), backend | Contraseña del rol `cipherbit_backend` |
| `ingestor_db_password.txt` | PostgreSQL (init), ingestor efímero | Contraseña del rol `cipherbit_ingestor` |
| `jenkins_api_token.txt` | Backend | Token API de Jenkins para lanzar jobs y consultar estado |
| `jenkins_webhook_token.txt` | Backend | Token para validar webhooks entrantes de Jenkins |
| `gitlab_access_token.txt` | Backend | Project Access Token de GitLab (scope `api`) |

### Permisos y ACL

```bash
# Permiso POSIX base: solo el propietario del fichero puede leerlo/escribirlo
chmod 0600 infra/secrets/*.txt

# ACL para lectura por los UID internos de los contenedores
# (ejecutar después de crear los ficheros)
cd infra
bash prepare-secret-permissions.sh
```

El script `prepare-secret-permissions.sh` aplica `chmod 0600` y añade entradas ACL con `setfacl`:
- UID interno del contenedor PostgreSQL (resuelto dinámicamente): lectura sobre los tres ficheros de contraseña de base de datos.
- UID `10001` (backend): lectura sobre `backend_db_password.txt`, `jenkins_api_token.txt`, `jenkins_webhook_token.txt`, `gitlab_access_token.txt`.

El ingestor recibe únicamente `ingestor_db_password.txt` en cada ejecución, montado por `run-devsecops-ingest-container.sh`.

> Fuente: `infra/prepare-secret-permissions.sh`

### Roles PostgreSQL

| Rol | Permisos | Límites |
|---|---|---|
| `cipherbit_owner` | DDL completo; aplica migraciones | No lo usan contenedores de aplicación; solo para operaciones administrativas deliberadas |
| `cipherbit_backend` | SELECT global; INSERT/UPDATE/DELETE en `manual_component`, `finding_triage`, `security_control_manual_assessment`; INSERT en `ai_recommendation`, `sca_deterministic_assessment` | `statement_timeout=30s`, `lock_timeout=5s`, máx. 30 conexiones |
| `cipherbit_ingestor` | SELECT global; INSERT/UPDATE en tablas de resultados (`project`, `vulnerability_bundle`, `analysis_execution`, `tool_run`, `artifact`, `product_component`, etc.) | `statement_timeout=15min`, `lock_timeout=10s`, máx. 5 conexiones |

El acceso por defecto a la base de datos y `CREATE` en el esquema `public` se revocan en el script de inicialización. Ningún contenedor de aplicación recibe la contraseña del propietario. El ingestor no puede borrar filas ni modificar las tablas manuales de triaje.

> Fuente: `infra/postgres/init/002-create-app-role.sh`

### Credenciales Jenkins necesarias

| ID credencial Jenkins | Tipo | Valor |
|---|---|---|
| `devsecops-ingestor-db-password` | Secret file | Mismo valor que `ingestor_db_password.txt` |
| `devsecops-jenkins-webhook-token` | Secret file | Mismo valor que `jenkins_webhook_token.txt` |
| `internal-registry-creds` | Username/Password | Credenciales del registry Docker interno |

> Fuente: `infra/README.md`, `ci/Jenkinsfile`

### Token GitLab

- Tipo recomendado: Project Access Token del proyecto analizado.
- Rol mínimo: `Reporter`.
- Scope requerido: `api` (lectura de API y creación/actualización de issues).
- Sin `write_repository`.
- Caducidad obligatoria con rotación planificada.

> Fuente: `infra/README.md`

---

## 8. Flujo funcional

1. **Jenkins ejecuta herramientas**: Coverity (SAST), Grype/Syft (SCA), EMBA (firmware), Gitleaks (secretos), fuzzing, etc. sobre el código fuente del proyecto analizado.

2. **Se guardan artefactos**: `scripts/ci/persist-devsecops-artifacts.sh` copia los resultados al snapshot `${LAB}/artifacts/${PROJECT}/${BUILD_NUMBER}/raw/results/` junto con metadatos de build.

3. **Se lanza el ingestor efímero**: `scripts/integration/run-devsecops-ingest-container.sh` crea un contenedor Docker temporal con la imagen del ingestor, conectado a la red `cipherbit_ingestion`, con el directorio de artefactos montado en solo lectura.

4. **El ingestor normaliza y persiste**: Ejecuta `run-devsecops-ingest.sh --mode ci`, parsea los resultados de las herramientas y los inserta en PostgreSQL usando el rol `cipherbit_ingestor`. Al finalizar, el contenedor se elimina automáticamente (`--rm`).

5. **El backend consulta PostgreSQL**: La API FastAPI usa SQLAlchemy con el rol `cipherbit_backend` para consultar hallazgos, ejecuciones, componentes y evaluaciones. Lee el índice NVD del directorio `/opt/devsecops-lab/imports` (montado en solo lectura).

6. **Nginx sirve el frontend y redirige `/api/`**: Las peticiones del navegador a `/api/` se redirigen por proxy al backend en `:8000`. Los estáticos de la SPA se sirven directamente. El endpoint `/healthz` responde sin proxiar al backend.

7. **El analista revisa resultados**: Accede a `http://127.0.0.1:3000` (o la dirección configurada), navega por proyectos, ejecuciones y hallazgos, y realiza el triaje.

8. **El triaje humano queda separado**: Las decisiones de triaje (`finding_triage`) persisten por fingerprint en PostgreSQL y son independientes de las evaluaciones automáticas (`sca_deterministic_assessment`) y recomendaciones (`ai_recommendation`). Modificar una evaluación no altera el estado de triaje.

9. **SAST puede utilizar Ollama**: Si `AI_ENABLED=true` y Ollama está disponible, el backend obtiene el código fuente del commit correspondiente desde GitLab, extrae la función C/C++ que contiene el hallazgo mediante Tree-sitter y envía el contexto acotado al modelo. El resultado se persiste en `ai_recommendation`.

10. **SCA usa evaluación determinista y contexto NVD local**: El backend evalúa compatibilidad CPE, límites de versión y árbol lógico NVD contra el índice `nvd-context.sqlite` del bundle activo. No invoca Ollama. El resultado se persiste en `sca_deterministic_assessment` sin modificar `finding_triage`.

> Fuente: `infra/docker-compose.yml`, `frontend/nginx.conf`, `scripts/integration/run-devsecops-ingest-container.sh`, `ingestor/bin/run-devsecops-ingest.sh`, `backend/app/core/config.py`, `infra/README.md`

---

## 9. Despliegue de la PoC en la VM Citrix

Esta es la ruta recomendada para desplegar la PoC en una VM Linux accesible
desde las máquinas Citrix. La construcción se realiza en un equipo corporativo
con acceso a los registries o mirrors necesarios. La VM recibe imágenes finales
ya construidas y no descarga ni compila dependencias.

Las imágenes de la plataforma son:

| Componente | Imagen |
|---|---|
| Backend | `cipherbit-appsec-backend:<VERSION>` |
| Frontend | `cipherbit-appsec-frontend:<VERSION>` |
| Ingestor | `cipherbit-appsec-ingestor:<VERSION>` |
| Base de datos | `postgres:16-alpine` |

Los nombres de los servicios Compose (`backend`, `frontend` y `postgres`), las
redes `cipherbit_*`, el volumen `cipherbit_postgres_data` y los roles
PostgreSQL `cipherbit_backend` y `cipherbit_ingestor` no cambian.

### 9.1. Requisitos de la VM

Dimensionamiento inicial recomendado para la PoC sin Ollama:

- 4 vCPU.
- 8-12 GB de RAM.
- 80-100 GB para sistema e imágenes.
- Un disco de datos independiente de al menos 300 GB para PostgreSQL,
  artefactos, monitorización y bundles.
- Ubuntu Server o Debian soportado por la organización.
- Resolución DNS y conectividad hacia GitLab y Jenkins internos.
- Acceso entrante al puerto de la aplicación exclusivamente desde las subredes
  Citrix autorizadas.

Con Ollama se recomiendan al menos 8 vCPU y 24-32 GB de RAM. Jenkins y las
herramientas de análisis no deberían ejecutarse en esta misma VM.

### 9.2. Preparar la release en el equipo corporativo

El equipo de preparación necesita Docker con contenedores Linux y acceso a
Internet o a los mirrors corporativos. Ejecutar desde la raíz del repositorio:

> Los comandos de esta sección son Bash. En Windows deben ejecutarse dentro de
> WSL, no en PowerShell. No añadir una barra invertida seguida de espacios
> (`\ `): Bash la interpreta como un argumento y ejecuta la línea siguiente
> como otro comando. Los comandos críticos de la PoC se muestran en una sola
> línea para que puedan copiarse desde Word o PDF sin romperse.

```bash
REPO="$(pwd -P)"
VERSION=0.1.0
RELEASE_DIR="${HOME}/cipherbit-appsec-release-${VERSION}"
mkdir -p "${RELEASE_DIR}"
```

La release debe partir de un commit identificado. Antes de construir:

```bash
git status --short
git rev-parse HEAD
```

No generar una release definitiva con cambios sin confirmar. Crear
`infra/.env.release` con la misma variable `VERSION`:

```bash
cd "${REPO}/infra"
bash prepare-poc-env.sh "${VERSION}" .env.release
```

El script se niega a sobrescribir el archivo. Si se está regenerando
deliberadamente una release, eliminar primero el `.env.release` anterior tras
comprobar que no contiene configuración que deba conservarse. Revisar en él los
valores de GitLab y Jenkins si también se utilizará para una prueba de arranque.

Construir las imágenes finales:

```bash
cd "${REPO}/infra"
docker pull postgres:16-alpine
docker compose --env-file .env.release -f docker-compose.yml build backend frontend
docker build -t "cipherbit-appsec-ingestor:${VERSION}" "${REPO}/ingestor"
```

Comprobar que las cuatro imágenes de ejecución existen:

```bash
docker image inspect "cipherbit-appsec-backend:${VERSION}" >/dev/null
docker image inspect "cipherbit-appsec-frontend:${VERSION}" >/dev/null
docker image inspect "cipherbit-appsec-ingestor:${VERSION}" >/dev/null
docker image inspect postgres:16-alpine >/dev/null
```

Las imágenes base `python`, `node` y `nginx` no necesitan transferirse: ya
están incorporadas en las imágenes finales. Exportar el conjunto de ejecución:

```bash
docker save postgres:16-alpine "cipherbit-appsec-backend:${VERSION}" "cipherbit-appsec-frontend:${VERSION}" "cipherbit-appsec-ingestor:${VERSION}" -o "${RELEASE_DIR}/cipherbit-appsec-images-${VERSION}.tar"
```

Empaquetar exactamente el commit utilizado para construir. El archivo no añade
un directorio raíz: este se creará explícitamente en la VM para evitar nombres
concatenados como `devsecops_platforminfra`:

```bash
cd "${REPO}"
git archive --format=tar.gz --output="${RELEASE_DIR}/cipherbit-appsec-platform-${VERSION}.tar.gz" HEAD
```

Registrar la revisión y calcular hashes:

```bash
git rev-parse HEAD > "${RELEASE_DIR}/GIT_COMMIT"
cd "${RELEASE_DIR}"
sha256sum "cipherbit-appsec-images-${VERSION}.tar" "cipherbit-appsec-platform-${VERSION}.tar.gz" GIT_COMMIT > SHA256SUMS
```

El directorio resultante que debe transferirse es:

```text
cipherbit-appsec-release-<VERSION>/
├── cipherbit-appsec-images-<VERSION>.tar
├── cipherbit-appsec-platform-<VERSION>.tar.gz
├── GIT_COMMIT
└── SHA256SUMS
```

No incluir `infra/.env`, `infra/.env.release` ni `infra/secrets/` en la
transferencia.

Antes de abandonar el equipo de preparación:

```bash
cd "${RELEASE_DIR}"
sha256sum -c SHA256SUMS
tar -tzf "cipherbit-appsec-platform-${VERSION}.tar.gz" | grep -E '^(infra/(\.env\.example|docker-compose\.yml|prepare-poc-env\.sh)|backend/Dockerfile|frontend/Dockerfile|ingestor/Dockerfile)$'
```

El segundo comando debe mostrar exactamente esos seis archivos. Si aparecen
rutas como `devsecops_platforminfra/`, regenerar el paquete con el comando
anterior.

### 9.3. Preparar la VM

Instalar Docker Engine, el plugin Compose, ACL, OpenSSL y CA corporativas desde
los repositorios aprobados:

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-plugin acl openssl ca-certificates
sudo systemctl enable --now docker

docker version
docker compose version
setfacl --version
```

El operador debe poder utilizar Docker. Si la política permite el grupo
`docker`, añadirlo y volver a iniciar sesión:

```bash
sudo usermod -aG docker "${USER}"
```

Pertenecer al grupo `docker` equivale prácticamente a disponer de privilegios
root sobre la VM. Limitar este acceso a los operadores de la PoC.

Crear los directorios persistentes:

```bash
VERSION=0.1.0
sudo mkdir -p /opt/devsecops-lab/platform /opt/devsecops-lab/imports /opt/devsecops-lab/artifacts /opt/devsecops-lab/monitoring /opt/devsecops-lab/vuln-dbs /opt/devsecops-lab/backups "/opt/cipherbit/releases/${VERSION}"
sudo chown -R "${USER}":"${USER}" /opt/devsecops-lab /opt/cipherbit
```

Si el agente Jenkins utiliza el UID/GID `101:103` definido en los Jenkinsfiles,
preparar los directorios en los que debe escribir:

```bash
sudo chown -R 101:103 /opt/devsecops-lab/artifacts /opt/devsecops-lab/monitoring /opt/devsecops-lab/imports
sudo chmod -R u+rwX,g+rwX,o-rwx /opt/devsecops-lab/artifacts /opt/devsecops-lab/monitoring /opt/devsecops-lab/imports
```

No utilizar permisos globales `777`.

Copiar primero los cuatro archivos de la release a
`/opt/cipherbit/releases/<VERSION>`. Crear el directorio no transfiere los
artefactos. Si la release está en el directorio Descargas de Windows y la VM de
prueba es WSL, un ejemplo es:

```bash
VERSION=0.1.0
WINDOWS_RELEASE="/mnt/c/Users/<USUARIO_WINDOWS>/Downloads/cipherbit-appsec-release-${VERSION}"
RELEASE_DIR="/opt/cipherbit/releases/${VERSION}"
cp "${WINDOWS_RELEASE}/cipherbit-appsec-images-${VERSION}.tar" "${RELEASE_DIR}/"
cp "${WINDOWS_RELEASE}/cipherbit-appsec-platform-${VERSION}.tar.gz" "${RELEASE_DIR}/"
cp "${WINDOWS_RELEASE}/GIT_COMMIT" "${WINDOWS_RELEASE}/SHA256SUMS" "${RELEASE_DIR}/"
```

En una VM Citrix distinta de WSL, utilizar el mecanismo de transferencia
corporativo y dejar esos mismos cuatro archivos en `RELEASE_DIR`. No copiar
los ficheros `*:Zone.Identifier` generados por Windows.

Después:

```bash
VERSION=0.1.0
RELEASE_DIR="/opt/cipherbit/releases/${VERSION}"
cd "${RELEASE_DIR}"
test -s "cipherbit-appsec-images-${VERSION}.tar"
test -s "cipherbit-appsec-platform-${VERSION}.tar.gz"
test -s GIT_COMMIT
test -s SHA256SUMS
sha256sum -c SHA256SUMS

docker load -i "cipherbit-appsec-images-${VERSION}.tar"

REPO=/opt/devsecops-lab/platform/devsecops_platform
mkdir -p "${REPO}"
tar -xzf "cipherbit-appsec-platform-${VERSION}.tar.gz" -C "${REPO}"

test -f "${REPO}/infra/docker-compose.yml"
test -f "${REPO}/infra/.env.example"
test -f "${REPO}/infra/prepare-poc-env.sh"
test -f "${REPO}/backend/Dockerfile"
test -f "${REPO}/frontend/Dockerfile"
test -f "${REPO}/ingestor/Dockerfile"
```

Errores observados durante la réplica y su interpretación:

| Mensaje | Causa | Corrección |
|---|---|---|
| `chown: cannot access ' '` o `docker load accepts no arguments` | Se copió `\ ` con un espacio después de la barra | Utilizar los comandos de una sola línea |
| `SHA256SUMS: No such file or directory` | El directorio de release estaba vacío | Copiar y validar los cuatro ficheros antes de continuar |
| `cipherbit-appsec-platform-0.1.0.tar.gz: No such file` | Se mezclaron paquetes `0.1.0` y `0.5.0` | Imágenes, plataforma, directorio y `VERSION` deben usar la misma versión |
| `${0.5.0}: bad substitution` | Se intentó usar una versión como nombre de variable | Ejecutar `VERSION=0.5.0` y referenciar `${VERSION}` |
| Directorios `devsecops_platforminfra`, `devsecops_platformbackend`, etc. | El paquete tenía un prefijo mal formado | Regenerar el paquete sin prefijo y extraerlo dentro de `${REPO}` |
| `Missing or empty secret` | La redirección se separó del `printf` | Crear cada token en una sola línea y comprobar `test -s` |
| `unable to prepare context: .../frontend not found` | `.env` apuntaba a `:local` y el repositorio estaba mal extraído | Generar `.env` con `prepare-poc-env.sh` y arrancar con `--no-build` |

Verificar que no falta ninguna imagen:

```bash
docker image inspect "cipherbit-appsec-backend:${VERSION}" >/dev/null
docker image inspect "cipherbit-appsec-frontend:${VERSION}" >/dev/null
docker image inspect "cipherbit-appsec-ingestor:${VERSION}" >/dev/null
docker image inspect postgres:16-alpine >/dev/null
```

### 9.4. Configurar la PoC

Crear la configuración de ejecución directamente con la versión cargada:

```bash
cd "${REPO}/infra"
bash prepare-poc-env.sh "${VERSION}"
```

No continuar con las imágenes `:local` de `.env.example`. El script se niega
a sobrescribir un `.env` existente; si ya existe una configuración real,
conservarla y actualizar manualmente únicamente las tres referencias de imagen.

Editar después los valores corporativos. El resultado principal debe ser:

```env
# Exposición de la PoC hacia las máquinas Citrix.
FRONTEND_BIND_ADDRESS=0.0.0.0
FRONTEND_PORT=3000

POSTGRES_IMAGE=postgres:16-alpine
BACKEND_IMAGE=cipherbit-appsec-backend:<VERSION>
FRONTEND_IMAGE=cipherbit-appsec-frontend:<VERSION>
INGESTOR_IMAGE=cipherbit-appsec-ingestor:<VERSION>

DEVSECOPS_LAB_ROOT=/opt/devsecops-lab

GITLAB_BASE_URL=https://gitlab.empresa.local
GITLAB_PROJECT_ID=grupo/proyecto
JENKINS_BASE_URL=https://jenkins.empresa.local
JENKINS_USERNAME=cipherbit-api
JENKINS_JOB_GENERAL=mosquitto-devsecops-local
JENKINS_JOB_MONITORING=mosquitto-vulnerability-monitoring
```

`GITLAB_BASE_URL` y `GITLAB_PROJECT_ID` son obligatorios en el Compose base.
Las URLs deben ser resolubles y alcanzables desde los contenedores. Si GitLab
o Jenkins usan una CA privada, la CA debe estar instalada en la imagen del
backend durante su construcción; no desactivar la validación TLS.

La PoC no implementa autenticación de usuarios. Se acepta la publicación en
`0.0.0.0:3000` para este entorno, pero el firewall de la VM o la infraestructura
Citrix debe limitar el acceso a las subredes autorizadas. No publicar los
puertos `8000` del backend ni `5432` de PostgreSQL.

Aplicar esta restricción preferentemente en el firewall Citrix o perimetral.
Si debe aplicarse en el propio host, coordinarla con el equipo de sistemas
mediante la cadena `DOCKER-USER` de iptables o su equivalente nftables. Una
regla UFW convencional puede no filtrar correctamente puertos publicados por
Docker. Verificar desde una red autorizada y otra no autorizada antes de dar la
PoC por accesible.

### 9.5. Crear secretos

Crear contraseñas distintas para cada rol:

```bash
cd "${REPO}/infra"

mkdir -p secrets
chmod 0700 secrets

openssl rand -hex 32 > secrets/postgres_owner_password.txt
openssl rand -hex 32 > secrets/backend_db_password.txt
openssl rand -hex 32 > secrets/ingestor_db_password.txt
printf '%s' '<TOKEN_API_JENKINS>' > secrets/jenkins_api_token.txt
printf '%s' '<TOKEN_WEBHOOK_JENKINS>' > secrets/jenkins_webhook_token.txt
printf '%s' '<TOKEN_GITLAB>' > secrets/gitlab_access_token.txt
for secret in secrets/*.txt; do test -s "${secret}" || { echo "Secreto vacío: ${secret}" >&2; exit 1; }; done
bash prepare-secret-permissions.sh
```

No ejecutar `bash bash prepare-secret-permissions.sh`; el comando correcto es
`bash prepare-secret-permissions.sh`. Si aparece `setfacl is required`, instalar
el paquete `acl` antes de repetir el script:

```bash
sudo apt-get update
sudo apt-get install -y acl
```

El token GitLab debe estar limitado al proyecto y disponer solo de los permisos
necesarios para consultar el repositorio y gestionar issues.

### 9.6. Validar y arrancar

El modo de producción offline combina el Compose base y su override offline.
No utilizar `docker-compose.dev.yml` en la VM:

```bash
cd "${REPO}/infra"
docker compose --env-file .env -f docker-compose.yml -f docker-compose.offline.yml config --images
```

La salida debe incluir:

```text
postgres:16-alpine
cipherbit-appsec-backend:<VERSION>
cipherbit-appsec-frontend:<VERSION>
```

El ingestor no aparece en `config --images` porque es un contenedor efímero
lanzado por Jenkins. Verificarlo aparte:

```bash
docker image inspect "cipherbit-appsec-ingestor:${VERSION}" >/dev/null
```

Si la salida contiene imágenes `:local`, detenerse y corregir `.env`:

```bash
grep -E '^(BACKEND_IMAGE|FRONTEND_IMAGE|INGESTOR_IMAGE)=' .env
docker image inspect "cipherbit-appsec-backend:${VERSION}" >/dev/null
docker image inspect "cipherbit-appsec-frontend:${VERSION}" >/dev/null
```

Arrancar:

```bash
docker compose --env-file .env -f docker-compose.yml -f docker-compose.offline.yml up -d --no-build
```

`--no-build` es obligatorio en la VM. Si una imagen no existe con la etiqueta
configurada, Compose debe fallar y no intentar usar los contextos
`../backend` o `../frontend`.

En una instalación limpia, PostgreSQL ejecuta automáticamente
`001-schema.sql` y `002-create-app-role.sh`. No aplicar manualmente las
migraciones sobre un volumen vacío.

### 9.7. Verificaciones posteriores

```bash
cd "${REPO}/infra"
docker compose --env-file .env -f docker-compose.yml -f docker-compose.offline.yml ps
curl --fail http://127.0.0.1:3000/healthz
curl --fail http://127.0.0.1:3000/api/v1/health
docker compose --env-file .env -f docker-compose.yml -f docker-compose.offline.yml exec backend python -m app.verify_gitlab
docker compose --env-file .env -f docker-compose.yml -f docker-compose.offline.yml port frontend 8080
docker port cipherbit-backend-1
docker port cipherbit-postgres-1
```

Los dos últimos comandos no deben mostrar puertos. Desde una máquina Citrix:

```text
http://<IP_O_DNS_DE_LA_VM>:3000
```

Si se utiliza DNS corporativo, la URL recomendada para la PoC es
`http://cipherbit-appsec.<dominio-interno>:3000`.

### 9.8. Configuración de Jenkins

Los jobs general y de monitorización deben utilizar:

```text
INGESTOR_IMAGE=cipherbit-appsec-ingestor:<VERSION>
DEVSECOPS_DOCKER_NETWORK=cipherbit_ingestion
DEVSECOPS_API_BASE_URL=http://<IP_O_DNS_DE_LA_VM>:3000/api/v1
DEVSECOPS_API_CONTAINER_BASE_URL=http://backend:8000/api/v1
```

Si Jenkins ejecuta en la misma VM y lanza el ingestor mediante Docker, puede
usar la red `cipherbit_ingestion`. Si está en otra máquina, no puede conectarse
a una red bridge local de Docker: será necesario desplegar un agente Jenkins en
la VM o revisar la topología de ingestión.

### 9.9. Parada, actualización y rollback

Parada sin pérdida de datos:

```bash
cd "${REPO}/infra"
docker compose --env-file .env -f docker-compose.yml -f docker-compose.offline.yml stop
```

Antes de actualizar, realizar un backup de PostgreSQL y conservar la release
anterior. Para cambiar de versión:

1. Cargar las nuevas imágenes con `docker load`.
2. Extraer el nuevo paquete de plataforma en un directorio versionado.
3. Revisar y aplicar las migraciones necesarias según la sección 11.
4. Actualizar `BACKEND_IMAGE`, `FRONTEND_IMAGE` e `INGESTOR_IMAGE`.
5. Ejecutar `docker compose up -d`.

El rollback de imágenes consiste en restaurar las referencias de la versión
anterior y recrear los servicios. Si la actualización modificó el esquema,
también puede ser necesario restaurar el backup de PostgreSQL.

---

## 9A. Recreación del host de desarrollo conectado

Esta sección es una referencia para desarrollo. No debe utilizarse como
procedimiento de despliegue de la VM Citrix.

### 1. Prerrequisitos

```bash
# Ubuntu/Debian con Docker Engine y soporte ACL
sudo apt-get update
sudo apt-get install -y docker.io acl git

# Verificar versión de Docker
docker version
```

### 2. Clonar el repositorio y preparar la raíz

```bash
sudo mkdir -p /opt/devsecops-lab/imports
sudo mkdir -p /opt/devsecops-lab/artifacts
sudo mkdir -p /opt/devsecops-lab/monitoring
sudo mkdir -p /opt/devsecops-lab/vuln-dbs
sudo mkdir -p /opt/devsecops-lab/platform

sudo git clone <URL_REPOSITORIO_PLATAFORMA> /opt/devsecops-lab/platform/devsecops_platform

REPO=/opt/devsecops-lab/platform/devsecops_platform
```

### 3. Crear `infra/.env`

```bash
cp "${REPO}/infra/.env.example" "${REPO}/infra/.env"
# Editar obligatoriamente:
#   GITLAB_BASE_URL=<GITLAB_URL_INTERNA>
#   GITLAB_PROJECT_ID=<NAMESPACE/PROYECTO>
# Revisar opcionalmente: JENKINS_BASE_URL, JENKINS_USERNAME, JENKINS_JOB_GENERAL, etc.
```

### 4. Crear los secretos

```bash
mkdir -p "${REPO}/infra/secrets"
chmod 700 "${REPO}/infra/secrets"

# Generar contraseñas aleatorias (sustituir <PLACEHOLDER> por valores reales generados)
openssl rand -hex 32 > "${REPO}/infra/secrets/postgres_owner_password.txt"
openssl rand -hex 32 > "${REPO}/infra/secrets/backend_db_password.txt"
openssl rand -hex 32 > "${REPO}/infra/secrets/ingestor_db_password.txt"

# Los siguientes valores los proporciona el operador:
echo "<TOKEN_API_JENKINS>"     > "${REPO}/infra/secrets/jenkins_api_token.txt"
echo "<TOKEN_WEBHOOK_JENKINS>" > "${REPO}/infra/secrets/jenkins_webhook_token.txt"
echo "<TOKEN_GITLAB_PAT>"      > "${REPO}/infra/secrets/gitlab_access_token.txt"
```

### 5. Configurar ACL de secretos

```bash
cd "${REPO}/infra"
bash prepare-secret-permissions.sh
```

### 6. Construir imágenes

```bash
cd "${REPO}/infra"
docker compose --env-file .env -f docker-compose.yml build
docker build -t "${INGESTOR_IMAGE:-cipherbit-appsec-ingestor:local}" "${REPO}/ingestor"
```

### 7. Arranque sin IA

```bash
cd "${REPO}/infra"
docker compose --env-file .env -f docker-compose.yml up -d
docker compose --env-file .env -f docker-compose.yml ps
```

### 8. Arranque opcional con IA (después de descargar el modelo, véase paso 9)

```bash
cd "${REPO}/infra"
docker compose --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.ai.yml \
  up -d
```

### 9. Descarga del modelo Ollama (solo en desarrollo)

```bash
# La red ai.dev.yml permite acceso temporal a Internet para Ollama
cd "${REPO}/infra"
docker compose --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  -f docker-compose.ai.yml \
  -f docker-compose.ai.dev.yml \
  up -d ollama

docker compose --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  -f docker-compose.ai.yml \
  -f docker-compose.ai.dev.yml \
  exec ollama sh -c 'ollama pull "$OLLAMA_MODEL"'

# Una vez descargado, recrear sin la red de descarga
docker compose --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.ai.yml \
  up -d --force-recreate ollama backend frontend
```

### 10. Inicialización limpia de PostgreSQL

Los scripts `001-schema.sql` y `002-create-app-role.sh` se ejecutan automáticamente al crear el volumen por primera vez. No es necesario ejecutarlos manualmente en una instalación limpia.

```bash
# Verificar que la base se ha inicializado correctamente
cd "${REPO}/infra"
docker compose --env-file .env -f docker-compose.yml \
  exec postgres pg_isready -U cipherbit_owner -d cipherbit
```

### 11. Diferencia entre instalación limpia y actualización

- **Instalación limpia**: el volumen `cipherbit_postgres_data` no existe. Los scripts de `docker-entrypoint-initdb.d/` se ejecutan una sola vez automáticamente.
- **Actualización**: el volumen existe. Los scripts de init NO se repiten. Aplicar migraciones manualmente (véase §11).

### 12. Importación de un bundle NVD/Grype

```bash
VULN_BUNDLE_SIGNING_FINGERPRINT=<HUELLA_GPG_LLAVE_FIRMANTE> \
LAB=/opt/devsecops-lab \
bash "${REPO}/scripts/monitoring/import-vuln-bundle.sh" \
  /ruta/al/vuln-intel-bundle-<TIMESTAMP>.tar.gz
```

### 13. Verificaciones de salud, redes y logs

```bash
cd "${REPO}/infra"

# Estado de contenedores
docker compose --env-file .env -f docker-compose.yml ps

# Logs
docker compose --env-file .env -f docker-compose.yml logs --tail=50 backend
docker compose --env-file .env -f docker-compose.yml logs --tail=50 postgres

# Healthchecks
docker inspect cipherbit-backend-1 --format '{{.State.Health.Status}}'
docker inspect cipherbit-postgres-1 --format '{{.State.Health.Status}}'

# Redes
docker network ls | grep cipherbit

# Puertos publicados (solo frontend debe aparecer)
docker compose --env-file .env -f docker-compose.yml port frontend 8080
```

### 14. Acceso

| Destino | URL |
|---|---|
| Frontend | `http://127.0.0.1:3000` |
| API (via Nginx) | `http://127.0.0.1:3000/api/v1/` |
| Swagger (solo en dev) | `http://127.0.0.1:3000/api/docs` |
| PostgreSQL (solo en dev) | `127.0.0.1:5432` |

### 15. Parada sin pérdida de datos

```bash
cd "${REPO}/infra"
docker compose --env-file .env -f docker-compose.yml stop
# Los volúmenes y datos se conservan
```

### 16. Reset destructivo (SOLO DESARROLLO — advertencia: ELIMINA TODOS LOS DATOS)

> **ADVERTENCIA**: El siguiente comando elimina el volumen PostgreSQL y todos los datos. Usar únicamente en entornos de desarrollo desechables.

```bash
cd "${REPO}/infra"
docker compose --env-file .env -f docker-compose.yml down
docker volume rm cipherbit_postgres_data
# Para recrear desde cero:
docker compose --env-file .env -f docker-compose.yml up -d
```

---

## 10. Recreación completa del host aislado

### Fase A: Máquina conectada de preparación

#### Construir y exportar imágenes base

```bash
# Obtener imágenes base
docker pull python:3.11-slim
docker pull node:20-alpine
docker pull nginx:alpine
docker pull postgres:16-alpine

# Calcular digests inmutables
docker image inspect python:3.11-slim --format '{{index .RepoDigests 0}}'
docker image inspect postgres:16-alpine --format '{{index .RepoDigests 0}}'
# Anotar los digests para usar en BACKEND_IMAGE, FRONTEND_IMAGE, etc.

# Exportar imágenes base (evitar latest como referencia final)
bash "${REPO}/scripts/offline/cache-docker-images.sh" /transfer/images
```

#### Construir imágenes de la plataforma usando mirrors internos

```bash
export REGISTRY=registry.internal:5000
export BUILD_NUMBER=<VERSION_INMUTABLE>

cd "${REPO}"
bash ci/scripts/build-backend.sh
bash ci/scripts/build-frontend.sh
bash ci/scripts/build-ingestor.sh
```

#### Exportar imágenes de la plataforma con tags inmutables

```bash
docker save "${REGISTRY}/cipherbit-appsec-backend:${BUILD_NUMBER}"   -o /transfer/images/cipherbit-appsec-backend-${BUILD_NUMBER}.tar
docker save "${REGISTRY}/cipherbit-appsec-frontend:${BUILD_NUMBER}"  -o /transfer/images/cipherbit-appsec-frontend-${BUILD_NUMBER}.tar
docker save "${REGISTRY}/cipherbit-appsec-ingestor:${BUILD_NUMBER}"  -o /transfer/images/cipherbit-appsec-ingestor-${BUILD_NUMBER}.tar

# Calcular checksums
sha256sum /transfer/images/*.tar > /transfer/images/SHA256SUMS
```

#### Listar archivos que deben transferirse

```
/transfer/
├── images/
│   ├── python-3.11-slim.tar
│   ├── node-20-alpine.tar
│   ├── nginx-alpine.tar
│   ├── postgres-16-alpine.tar
│   ├── cipherbit-appsec-backend-<VERSION>.tar
│   ├── cipherbit-appsec-frontend-<VERSION>.tar
│   ├── cipherbit-appsec-ingestor-<VERSION>.tar
│   └── SHA256SUMS
├── vuln-intel-bundle-<TIMESTAMP>.tar.gz
├── vuln-intel-bundle-<TIMESTAMP>.tar.gz.sha256
├── vuln-intel-bundle-<TIMESTAMP>.tar.gz.ready
├── ollama-models.tgz            # Solo si se usa IA
├── ollama-models.tgz.sha256     # Solo si se usa IA
└── plataforma/                  # Checkout del repositorio
    └── devsecops_platform/
```

### Fase B: Transferencia

Antes de introducir artefactos en el host aislado, verificar:

1. **Checksums**: `sha256sum -c /transfer/images/SHA256SUMS`
2. **Firma GPG del bundle**: verificar `SHA256SUMS.asc` con la llave pública del host frontera
3. **Inventario completo**: confirmar que todos los ficheros listados están presentes y no vacíos
4. **Custodia del medio**: documentar quién transfirió, cuándo y en qué medio físico
5. **Correspondencia imagen/digest**: anotar el digest de cada imagen antes de exportar y verificar tras cargar

### Fase C: Host aislado

#### Preparar estructura de directorios

```bash
sudo mkdir -p /opt/devsecops-lab/{imports,vuln-dbs,artifacts,monitoring,incoming-vuln-bundles,platform}
sudo chown -R <OPERADOR_USER>: /opt/devsecops-lab
```

#### Cargar imágenes Docker

```bash
for tar in /transfer/images/*.tar; do
  docker load -i "${tar}"
done

# Verificar disponibilidad
docker images | grep cipherbit
docker images | grep postgres
```

#### Copiar el repositorio de la plataforma

```bash
cp -a /transfer/plataforma/devsecops_platform /opt/devsecops-lab/platform/
REPO=/opt/devsecops-lab/platform/devsecops_platform
```

#### Preparar `.env` con referencias inmutables

```bash
cp "${REPO}/infra/.env.example" "${REPO}/infra/.env"

# Editar y sustituir con los digests o tags inmutables obtenidos en Fase A
# Ejemplo usando digest:
# POSTGRES_IMAGE=postgres:16-alpine@sha256:<DIGEST>
# BACKEND_IMAGE=registry.internal:5000/cipherbit-appsec-backend@sha256:<DIGEST>
# FRONTEND_IMAGE=registry.internal:5000/cipherbit-appsec-frontend@sha256:<DIGEST>
# INGESTOR_IMAGE=registry.internal:5000/cipherbit-appsec-ingestor@sha256:<DIGEST>

# Configurar GitLab interno alcanzable desde el host aislado
# GITLAB_BASE_URL=<GITLAB_URL_INTERNA>
# GITLAB_PROJECT_ID=<NAMESPACE/PROYECTO>
```

#### Crear secretos y configurar ACL

```bash
mkdir -p "${REPO}/infra/secrets"
chmod 700 "${REPO}/infra/secrets"

# Generar contraseñas
openssl rand -hex 32 > "${REPO}/infra/secrets/postgres_owner_password.txt"
openssl rand -hex 32 > "${REPO}/infra/secrets/backend_db_password.txt"
openssl rand -hex 32 > "${REPO}/infra/secrets/ingestor_db_password.txt"
echo "<TOKEN_API_JENKINS>"     > "${REPO}/infra/secrets/jenkins_api_token.txt"
echo "<TOKEN_WEBHOOK_JENKINS>" > "${REPO}/infra/secrets/jenkins_webhook_token.txt"
echo "<TOKEN_GITLAB_PAT>"      > "${REPO}/infra/secrets/gitlab_access_token.txt"

cd "${REPO}/infra"
bash prepare-secret-permissions.sh
```

#### Arrancar la plataforma (sin IA)

```bash
cd "${REPO}/infra"
docker compose --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.offline.yml \
  up -d
```

#### Arrancar opcionalmente con IA

```bash
# NO incluir docker-compose.ai.dev.yml ni docker-compose.dev.yml en el host aislado
cd "${REPO}/infra"
docker compose --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.offline.yml \
  -f docker-compose.ai.yml \
  -f docker-compose.ai.offline.yml \
  up -d
```

#### Restaurar volumen Ollama (si se usa IA)

```bash
sha256sum -c /transfer/ollama-models.tgz.sha256
docker volume create cipherbit_ollama_models

docker run --rm \
  -v cipherbit_ollama_models:/models \
  -v /transfer:/backup:ro \
  python:3.11-slim \
  tar -C /models -xzf /backup/ollama-models.tgz
```

#### Importar el bundle de vulnerabilidades

```bash
VULN_BUNDLE_SIGNING_FINGERPRINT=<HUELLA_GPG_LLAVE_FRONTERA> \
LAB=/opt/devsecops-lab \
bash "${REPO}/scripts/monitoring/import-vuln-bundle.sh" \
  /transfer/vuln-intel-bundle-<TIMESTAMP>.tar.gz
```

#### Verificaciones post-despliegue

```bash
cd "${REPO}/infra"

# Estado
docker compose --env-file .env -f docker-compose.yml -f docker-compose.offline.yml ps

# Verificar que ningún puerto inesperado está publicado
docker compose --env-file .env -f docker-compose.yml -f docker-compose.offline.yml port frontend 8080
docker port cipherbit-ollama-1  # No debe mostrar puertos

# Verificar salud
docker inspect cipherbit-backend-1 --format '{{.State.Health.Status}}'
docker inspect cipherbit-postgres-1 --format '{{.State.Health.Status}}'

# Verificar acceso del backend al índice NVD
docker compose --env-file .env -f docker-compose.yml -f docker-compose.offline.yml \
  exec backend python -c "
from pathlib import Path
p = Path('/opt/devsecops-lab/imports')
dbs = sorted(p.glob('vuln-intel-bundle-*/nvd/nvd-context.sqlite'))
print('NVD indices disponibles:', len(dbs))
for db in dbs:
    print(' ', db)
"

# Verificar que no se intenta descargar ninguna imagen
docker events --filter event=pull &
EVENTS_PID=$!
sleep 5
kill $EVENTS_PID 2>/dev/null || true
# No debe haber aparecido ningún evento de pull
```

---

## 11. PostgreSQL: instalación y actualización

### Instalación limpia

Al crear el volumen `cipherbit_postgres_data` por primera vez, Docker ejecuta automáticamente los scripts de `docker-entrypoint-initdb.d/`:

1. `001-schema.sql` → `ingestor/docs/bbdd/schema_v45.sql`: crea el esquema completo (tablas, tipos, índices, comentarios).
2. `002-create-app-role.sh` → `infra/postgres/init/002-create-app-role.sh`: crea los roles `cipherbit_backend` y `cipherbit_ingestor` con sus contraseñas y privilegios.

**No ejecutar las migraciones históricas sobre una instalación limpia.** El esquema `schema_v45.sql` ya incorpora el estado final. Las migraciones son exclusivamente para actualizar instalaciones existentes que tienen un esquema anterior.

> Fuente: `infra/docker-compose.yml`, `ingestor/docs/bbdd/schema_v45.sql`, `infra/postgres/init/002-create-app-role.sh`

### Actualización de instalación existente

#### 1. Copia de seguridad previa

```bash
cd "${REPO}/infra"
docker compose --env-file .env -f docker-compose.yml \
  exec postgres sh -c \
  'PGPASSWORD="$(cat /run/secrets/postgres_owner_password)" \
   pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --schema-only' \
  > /tmp/schema-backup-$(date +%Y%m%d).sql
```

#### 2. Inspeccionar el esquema actual

```bash
cd "${REPO}/infra"
docker compose --env-file .env -f docker-compose.yml \
  exec postgres sh -c \
  'PGPASSWORD="$(cat /run/secrets/postgres_owner_password)" \
   psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "\dt"'
```

#### 3. Aplicar migraciones disponibles

Las migraciones disponibles en el repositorio son:

| Migración | Propósito |
|---|---|
| `005-ai-triage-assessments.sql` | Crea la tabla `ai_triage_assessment` para evaluaciones SCA basadas en IA |
| `006-sca-ai-triage-by-fingerprint.sql` | Migra `ai_triage_assessment` a identificación por fingerprint de proyecto |
| `007-sca-nvd-ai-context.sql` | Añade columnas NVD a `vulnerability_bundle`; renombra columna en `sca_finding`; añade `context_snapshot` a `ai_triage_assessment` |
| `008-sca-deterministic-assessments.sql` | **ELIMINA** `ai_triage_assessment` y `legacy_ai_triage_assessment`; crea `sca_deterministic_assessment` |

> **ADVERTENCIA CRÍTICA**: La migración `008-sca-deterministic-assessments.sql` ejecuta `DROP TABLE IF EXISTS legacy_ai_triage_assessment` y `DROP TABLE IF EXISTS ai_triage_assessment`. **Elimina definitiva e irrecuperablemente** todos los datos de esas tablas. No archiva ni traslada las filas. Hacer copia de seguridad completa antes de aplicarla.

```bash
cd "${REPO}/infra"

# Aplicar cada migración necesaria con ON_ERROR_STOP=1
for MIGRATION in \
  postgres/migrations/005-ai-triage-assessments.sql \
  postgres/migrations/006-sca-ai-triage-by-fingerprint.sql \
  postgres/migrations/007-sca-nvd-ai-context.sql \
  postgres/migrations/008-sca-deterministic-assessments.sql; do

  echo "=== Aplicando ${MIGRATION} ==="
  docker compose --env-file .env -f docker-compose.yml \
    exec -T postgres sh -c \
    'PGPASSWORD="$(cat /run/secrets/postgres_owner_password)" exec psql \
     -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
    < "${MIGRATION}"
  echo "=== ${MIGRATION} aplicada ==="
done
```

#### 4. Verificación posterior

```bash
cd "${REPO}/infra"
docker compose --env-file .env -f docker-compose.yml \
  exec postgres sh -c \
  'PGPASSWORD="$(cat /run/secrets/postgres_owner_password)" \
   psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
   -c "\dt" \
   -c "\dp sca_deterministic_assessment"'
```

#### 5. Estrategia de recuperación

Si una migración falla (todas están dentro de `BEGIN/COMMIT`), el bloque completo se deshace automáticamente. Restaurar desde la copia de seguridad si el estado queda inconsistente.

**El repositorio contiene las migraciones 005 a 008.** Si la instalación existente tiene un esquema anterior a la versión 005, no es posible reconstruir la cadena completa de migraciones desde el repositorio actual.

---

## 12. Bundle de inteligencia de vulnerabilidades

El bundle (*bundle*: paquete firmado y verificable que agrupa la base de datos de Grype y el índice NVD para transferencia manual al host aislado) sigue este flujo:

```
Host frontera conectado
    ├── Descarga NVD JSON 2.0 (nvdcve-2.0-YYYY.json.gz, desde NVD_FIRST_YEAR hasta año actual)
    ├── Verifica checksum SHA-256 de cada feed contra su .meta
    ├── Actualiza base de datos de Grype (grype db update)
    ├── Construye índice SQLite consolidado (nvd/nvd-context.sqlite)
    ├── Genera manifest.json con metadatos y firma GPG
    ├── Calcula SHA256SUMS de todos los ficheros
    ├── Firma SHA256SUMS con clave GPG (SHA256SUMS.asc)
    └── Empaqueta en vuln-intel-bundle-<TIMESTAMP>.tar.gz
           + .sha256 externo
           + .ready (indicador de transferencia)

  ──── Transferencia manual verificada ────

Host aislado
    ├── Verificar checksum externo: sha256sum -c *.sha256
    ├── Extraer archivo y verificar estructura
    ├── Verificar firma GPG contra VULN_BUNDLE_SIGNING_FINGERPRINT
    ├── Verificar SHA256SUMS internos
    ├── Verificar integridad SQLite y versión de esquema
    └── Instalar en /opt/devsecops-lab/imports/ y actualizar symlinks en vuln-dbs/
```

### Generación del bundle (host frontera)

```bash
# Prerrequisitos: grype, gpg con clave de firma, python3, curl
export DEVSECOPS_FRONTIER_ROOT=/opt/devsecops-frontier
export GPG_SIGNING_KEY=<ID_LLAVE_GPG_FIRMA>

bash "${REPO}/scripts/frontier/build-vuln-bundle.sh"

# El bundle queda en: /opt/devsecops-frontier/out/vuln-intel-bundle-<TIMESTAMP>.tar.gz
```

El bundle contiene:
- Base de datos de Grype (`grype/`)
- Estado de la base Grype (`grype-db-status.json`)
- Índice NVD consolidado (`nvd/nvd-context.sqlite`)
- Inventario de feeds (`nvd/feed-inventory.json`)
- Informe de construcción (`nvd/build-report.json`)
- Manifiesto (`manifest.json`)
- Checksums internos (`SHA256SUMS`)
- Firma GPG (`SHA256SUMS.asc`)

### Importación verificada (host aislado)

```bash
VULN_BUNDLE_SIGNING_FINGERPRINT=<HUELLA_40_CHARS_LLAVE_FRONTERA> \
LAB=/opt/devsecops-lab \
bash "${REPO}/scripts/monitoring/import-vuln-bundle.sh" \
  /ruta/al/vuln-intel-bundle-<TIMESTAMP>.tar.gz
```

El script verifica: checksum externo, nombre de fichero, estructura del archivo, firma GPG (contra la huella configurada exactamente), SHA256SUMS internos, integridad SQLite y versión de esquema. Solo tras todas las verificaciones instala el bundle.

> Fuente: `scripts/frontier/build-vuln-bundle.sh`, `scripts/monitoring/import-vuln-bundle.sh`

---

## 13. Jenkins e ingestor efímero

El ingestor no es un servicio permanente de Compose porque su ejecución es puntual: se lanza para cada build CI o cada reanálisis de monitorización, consume la contraseña de base de datos solo durante esa ejecución y se elimina al terminar. Esto reduce la superficie de ataque y evita conexiones persistentes innecesarias a PostgreSQL.

### Configuración requerida en Jenkins

**Propiedades globales**:

```
DEVSECOPS_API_BASE_URL=http://127.0.0.1:3000/api/v1
DEVSECOPS_API_CONTAINER_BASE_URL=http://backend:8000/api/v1
INGESTOR_IMAGE=<INGESTOR_IMAGE_INMUTABLE>
DEVSECOPS_DOCKER_NETWORK=cipherbit_ingestion
```

**Credenciales**:

```
devsecops-ingestor-db-password  → Secret file (ingestor_db_password.txt)
devsecops-jenkins-webhook-token → Secret file (jenkins_webhook_token.txt)
internal-registry-creds         → Username/Password (registry Docker interno)
```

### Montajes del ingestor efímero

| Montaje | Modo | Propósito |
|---|---|---|
| Directorio workspace del job | `ro` | Código fuente del proyecto analizado |
| `${LAB}/artifacts/${PROJECT}` | `ro` | Snapshots de builds almacenados (modo CI) |
| `${LAB}/monitoring/${PROJECT}/runs/${BUILD}` | `rw` | Resultados del reanálisis (modo monitoring) |
| Fichero de contraseña ingestor | `ro` | `/run/secrets/ingestor_db_password` |

### Modos de ejecución

| Modo | `--mode` | Origen de datos | Tipo de ejecución registrado |
|---|---|---|---|
| CI | `ci` | `${LAB}/artifacts/${PROJECT}/${BUILD_NUMBER}/raw/results/` | `ci_pipeline` |
| Monitoring | `monitoring` | `${LAB}/monitoring/${PROJECT}/runs/${BUILD_NUMBER}/etl/*/raw/results/` | `offline_reanalysis` |

```bash
# Ejemplo: lanzar el ingestor en modo CI desde un Jenkinsfile
LAB=/opt/devsecops-lab \
DEVSECOPS_DB_PASSWORD_FILE=/ruta/al/secreto \
PROJECT_NAME=<PROYECTO> \
BUILD_NUMBER=${BUILD_NUMBER} \
bash "${REPO}/scripts/integration/run-devsecops-ingest-container.sh" --mode ci
```

### UID/GID y permisos

El contenedor se ejecuta con el UID/GID del agente Jenkins (`--user $(id -u):$(id -g)`). El UID `101:103` (por convención) debe tener permisos de escritura en `/opt/devsecops-lab/artifacts` y `/opt/devsecops-lab/monitoring`. No se deben conceder permisos `777`.

### Riesgo del socket Docker

El agente Jenkins necesita acceso al daemon Docker para lanzar el contenedor ingestor. Un usuario con acceso al socket Docker tiene privilegios equivalentes a root sobre el host. Restringir estrictamente quién puede modificar o ejecutar los jobs que usan este socket.

> Fuente: `scripts/integration/run-devsecops-ingest-container.sh`, `ingestor/bin/run-devsecops-ingest.sh`, `infra/README.md`

---

## 14. IA local opcional

Ollama únicamente es necesario para las recomendaciones SAST (extracción de función C/C++ y generación de recomendación por LLM). La evaluación SCA determinista no invoca Ollama en ningún caso.

| Característica | Valor |
|---|---|
| Habilitación | `AI_ENABLED=true` en `infra/.env` + incluir `docker-compose.ai.yml` |
| Puertos publicados | Ninguno (`OLLAMA_HOST=0.0.0.0:11434` solo es escuchado internamente) |
| Montajes de repositorio o artefactos | Ninguno |
| Acceso a Internet | Bloqueado (`OLLAMA_NO_CLOUD=true` fijo en `docker-compose.ai.yml`) |
| Red | `ai` (bridge interno; solo backend ↔ ollama) |
| Límite memoria | `OLLAMA_MEMORY_LIMIT=7g` (configurable) |
| Límite CPUs | `OLLAMA_CPUS=3.0` (configurable) |
| Modelo por defecto | `qwen2.5-coder:3b` |
| Modelos cargados simultáneamente | 1 |
| Keep-alive | `2m` (el modelo se descarga de RAM tras 2 minutos de inactividad) |

### Transporte offline del volumen de modelos

```bash
# En el host de desarrollo (después de descargar el modelo)
docker run --rm \
  -v cipherbit_ollama_models:/models:ro \
  -v "$PWD":/backup \
  python:3.11-slim \
  tar -C /models -czf /backup/ollama-models.tgz .

sha256sum ollama-models.tgz > ollama-models.tgz.sha256
```

### Verificar la integración desde el backend

```bash
cd "${REPO}/infra"
docker compose --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.ai.yml \
  exec backend python -m app.verify_ollama
```

> Fuente: `infra/docker-compose.ai.yml`, `infra/docker-compose.ai.offline.yml`, `infra/docker-compose.ai.dev.yml`, `infra/README.md`, `backend/app/core/config.py`

---

## 15. Seguridad y limitaciones

| Control | Implementación actual | Riesgo residual |
|---|---|---|
| Redes internas | `database`, `ingestion`, `jenkins_api`, `ai` con `internal: true` | Un contenedor comprometido en esas redes puede contactar a otros servicios de la misma red |
| Solo frontend publicado | `ports` solo en `frontend`; backend y PostgreSQL sin binding externo | Si `FRONTEND_BIND_ADDRESS` cambia a `0.0.0.0` sin autenticación, toda la red local tiene acceso |
| Contenedores `read_only` | `read_only: true` en backend, frontend, postgres y ollama | Las escrituras necesarias usan `tmpfs`; no mitiga vulnerabilidades en memoria |
| `cap_drop: ALL` | Backend, frontend, ollama | PostgreSQL no aplica `cap_drop`; el ingestor lo aplica vía flags de `docker run` |
| `no-new-privileges` | Backend, frontend, ollama | Ídem anterior para PostgreSQL |
| Límites de procesos | `pids_limit` en todos los servicios permanentes | No impide agotamiento de otros recursos (memoria, descriptores) |
| Secretos mediante ficheros | `secrets:` en Compose; lectura por ACL | Los ficheros existen en el host con permisos `0600`; acceso root al host los expone |
| Roles PostgreSQL mínimos | Tres roles con privilegios diferenciados; PUBLIC revocado | La contraseña del propietario no está en contenedores, pero sí en un fichero del host |
| Verificación de bundles | SHA-256 + firma GPG en importación | Depende de la integridad de la clave GPG del host frontera |
| Imágenes inmutables | `pull_policy: never`; referencias por digest en offline | En desarrollo se usan tags mutables (`local`, `latest`) |
| Ausencia de autenticación de usuarios | Sin autenticación ni autorización de usuarios en la aplicación | Riesgo aceptado para la PoC. Si se usa `0.0.0.0:3000`, Citrix o el firewall deben limitar el acceso a las subredes autorizadas |
| Socket Docker en Jenkins | Acceso al daemon para lanzar el ingestor | Equivale a privilegios root sobre el host; no hay aislamiento adicional actualmente |
| Dependencia de GitLab interno | Backend requiere GitLab alcanzable para SAST y creación de issues | Fallo del GitLab interno bloquea funcionalidades de código fuente e integración de issues |
| CA privada | GitLab interno puede usar CA privada | Si la CA no se incorpora a la imagen del backend, la validación TLS fallará; no desactivar la verificación |
| Retención de artefactos | `cleanup-monitoring-retention.sh` gestiona retención de monitorización | La retención de snapshots CI (`artifacts/`) no está automatizada en el repositorio |
| Alta disponibilidad y backups | No implementados en esta infraestructura | La pérdida del volumen `postgres_data` es irrecuperable sin backup externo |

---

## 16. Operación cotidiana

| Operación | Comando |
|---|---|
| Estado de servicios | `docker compose --env-file .env -f docker-compose.yml ps` |
| Logs de un servicio | `docker compose --env-file .env -f docker-compose.yml logs -f backend` |
| Health del backend | `docker inspect cipherbit-backend-1 --format '{{.State.Health.Status}}'` |
| Health de PostgreSQL | `docker inspect cipherbit-postgres-1 --format '{{.State.Health.Status}}'` |
| Reiniciar un servicio | `docker compose --env-file .env -f docker-compose.yml restart backend` |
| Reconstruir un servicio | `docker compose --env-file .env -f docker-compose.yml up -d --build backend` |
| Backup PostgreSQL | `docker compose --env-file .env -f docker-compose.yml exec postgres sh -c 'PGPASSWORD="$(cat /run/secrets/postgres_owner_password)" pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > backup.sql` |
| Restaurar backup | `docker compose --env-file .env -f docker-compose.yml exec -T postgres sh -c 'PGPASSWORD="$(cat /run/secrets/postgres_owner_password)" psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < backup.sql` |
| Importar bundle de vulnerabilidades | `LAB=/opt/devsecops-lab VULN_BUNDLE_SIGNING_FINGERPRINT=<HUELLA> bash scripts/monitoring/import-vuln-bundle.sh <bundle>.tar.gz` |
| Verificar modelo Ollama | `docker compose --env-file .env -f docker-compose.yml -f docker-compose.ai.yml exec backend python -m app.verify_ollama` |
| Verificar conectividad GitLab | `docker compose --env-file .env -f docker-compose.yml exec backend python -m app.verify_gitlab` |
| Inspección de redes | `docker network ls \| grep cipherbit` |
| Puertos publicados | `docker compose --env-file .env -f docker-compose.yml port frontend 8080` |
| Parada segura | `docker compose --env-file .env -f docker-compose.yml stop` |
| Retención de monitorización | `TARGET_PROJECT=<PROYECTO> LAB=/opt/devsecops-lab bash scripts/monitoring/cleanup-monitoring-retention.sh` |

Todos los comandos se ejecutan desde `<RUTA_REPOSITORIO>/infra` salvo los que incluyen rutas absolutas.

---

## 17. Checklist final

### PoC Citrix lista

- [ ] La release parte de un commit identificado y `GIT_COMMIT` contiene su hash
- [ ] Las imágenes se llaman `cipherbit-appsec-backend`, `cipherbit-appsec-frontend` y `cipherbit-appsec-ingestor`
- [ ] `sha256sum -c SHA256SUMS` finaliza sin errores en la VM
- [ ] Las cuatro imágenes de ejecución están disponibles después de `docker load`
- [ ] `infra/.env` referencia la misma versión cargada de las tres imágenes Cipherbit AppSec
- [ ] `FRONTEND_BIND_ADDRESS=0.0.0.0` solo si el firewall limita el puerto `3000` a las redes Citrix
- [ ] Backend y PostgreSQL no publican los puertos `8000` ni `5432`
- [ ] Los seis secretos existen, tienen valores no vacíos y se han aplicado sus ACL
- [ ] El stack arranca con `docker-compose.yml` y `docker-compose.offline.yml`, sin overrides de desarrollo
- [ ] `frontend`, `backend` y `postgres` aparecen en estado `healthy`
- [ ] `/healthz` y `/api/v1/health` responden correctamente
- [ ] El backend verifica la conectividad con GitLab interno
- [ ] Jenkins utiliza `cipherbit-appsec-ingestor:<VERSION>`
- [ ] La aplicación es accesible desde una máquina Citrix autorizada
- [ ] Existe un backup externo de PostgreSQL y una release anterior para rollback

### Host de desarrollo listo

- [ ] Docker Engine instalado y operativo (`docker version`)
- [ ] Paquete `acl` instalado (`setfacl --version`)
- [ ] Repositorio clonado bajo `/opt/devsecops-lab/platform/devsecops_platform`
- [ ] `infra/.env` creado a partir de `.env.example` con `GITLAB_BASE_URL` y `GITLAB_PROJECT_ID` configurados
- [ ] Los seis ficheros de secretos existen y no están vacíos (`ls -la infra/secrets/*.txt`)
- [ ] `prepare-secret-permissions.sh` ejecutado sin errores
- [ ] Imágenes backend, frontend e ingestor construidas (`docker images | grep cipherbit`)
- [ ] `docker compose ps` muestra los tres servicios permanentes en estado `healthy`
- [ ] Frontend accesible en `http://127.0.0.1:3000`
- [ ] Backend responde en `http://127.0.0.1:3000/api/v1/health`
- [ ] PostgreSQL responde a `pg_isready` dentro del contenedor
- [ ] Bundle de vulnerabilidades importado y symlink `vuln-dbs/current` apuntando al bundle activo
- [ ] Backend puede leer el índice NVD (`nvd-context.sqlite` accesible desde el contenedor)
- [ ] Ningún puerto inesperado publicado (`docker compose port`)
- [ ] GitLab accesible desde el backend (`python -m app.verify_gitlab`)

### Host aislado listo

- [ ] Sin conectividad a Internet verificada (`curl -I https://example.com` falla)
- [ ] Todas las imágenes cargadas con `docker load` y disponibles localmente
- [ ] Checksums de imágenes verificados contra `SHA256SUMS`
- [ ] `infra/.env` usa referencias inmutables (digest o tag fijo, no `latest`)
- [ ] Los seis ficheros de secretos creados con valores únicos
- [ ] `prepare-secret-permissions.sh` ejecutado sin errores
- [ ] Stack iniciado con `docker-compose.yml` + `docker-compose.offline.yml`
- [ ] `pull_policy: never` activo; ningún `docker pull` durante el arranque (`docker events`)
- [ ] Los tres servicios permanentes en estado `healthy`
- [ ] Frontend accesible en el bind configurado
- [ ] Bundle de vulnerabilidades importado y verificado
- [ ] Backend puede acceder a `nvd-context.sqlite`
- [ ] Ingestor puede conectar a PostgreSQL a través de la red `cipherbit_ingestion`
- [ ] Ollama (si aplica): sin puertos publicados y modelo disponible (`ollama list`)
- [ ] Retención de artefactos configurada en Jenkins
