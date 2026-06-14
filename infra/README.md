# Despliegue con Docker Compose

La plataforma permanente contiene tres servicios:

- `frontend`: build estatico servido por Nginx; unico puerto publicado.
- `backend`: FastAPI privada, accesible desde Nginx.
- `postgres`: base persistente en una red Docker interna.

El ingestor no es un servicio permanente. Jenkins crea un contenedor efimero,
lo conecta a la red exclusiva `cipherbit_ingestion` y lo elimina al finalizar.

La IA local es opcional. Al incluir `docker-compose.ai.yml`, se añade Ollama
en una red interna exclusiva con el backend. Ollama no publica puertos, no
recibe secretos y no monta el repositorio ni los artefactos.
`OLLAMA_NO_CLOUD=true` queda fijado en el Compose de IA para impedir consultas
a servicios remotos y el uso de modelos cloud, tambien durante el desarrollo.
Este control no se puede desactivar mediante `infra/.env`.

## Preparacion

1. Copia `infra/.env.example` a `infra/.env`.
2. Crea valores aleatorios y distintos en:

   - `infra/secrets/postgres_owner_password.txt`
   - `infra/secrets/backend_db_password.txt`
   - `infra/secrets/ingestor_db_password.txt`
   - `infra/secrets/jenkins_api_token.txt`
   - `infra/secrets/jenkins_webhook_token.txt`
   - `infra/secrets/gitlab_access_token.txt`

3. Instala soporte ACL y prepara permisos para los usuarios no-root de los
   contenedores:

   ```bash
   sudo apt-get install -y acl
   cd infra
   bash prepare-secret-permissions.sh
   ```

   El script mantiene `0600` como permiso POSIX y añade lectura ACL solamente
   al UID interno de PostgreSQL para las claves de inicializacion y al UID
   `10001` del backend para sus cuatro secretos.

Los secretos reales estan ignorados por Git. No reutilices una clave entre
roles. En Docker Compose local, los secretos basados en ficheros conservan los
permisos del host; por eso este paso es obligatorio antes del primer arranque.

El token GitLab debe ser tecnico y estar limitado al proyecto configurado. Debe
poder leer el repositorio y crear o actualizar issues, sin permisos
administrativos.

Configuracion recomendada en GitLab:

- Tipo: Project Access Token del proyecto analizado.
- Rol: `Reporter` o el minimo superior requerido por la politica de la instancia.
- Scope: `api`, necesario para leer la API y crear/actualizar issues.
- Sin `write_repository`: la plataforma no modifica el codigo fuente.
- Caducidad obligatoria y rotacion planificada.

Guarda su valor, sin espacios ni saltos adicionales, en
`infra/secrets/gitlab_access_token.txt`. Configura en `infra/.env`:

```env
GITLAB_BASE_URL=https://gitlab.internal
GITLAB_PROJECT_ID=grupo/proyecto
GITLAB_ISSUE_LABELS=devsecops
GITLAB_ISSUE_DUE_DAYS=7
GITLAB_SOURCE_CONTEXT_LINES=8
```

`GITLAB_BASE_URL` debe ser resoluble y alcanzable desde el contenedor backend.
Si GitLab utiliza una CA privada, incorpora esa CA al trust store de la imagen;
no desactives la validacion TLS.

## Desarrollo con Internet

```bash
cd infra
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
docker build -t cipherbit-ingestor:local ../ingestor
docker compose ps
```

La interfaz escucha por defecto en `127.0.0.1:3000`. El override de desarrollo
habilita Swagger y recarga de codigo; no debe usarse en el host aislado.

## Recomendaciones IA locales con Ollama

La primera POC utiliza `qwen2.5-coder:3b`. El modelo de 7B puede evaluarse
después para comparar calidad y latencia. No ejecutes inferencias mientras
Jenkins, Coverity o EMBA estén consumiendo intensivamente la RAM del host.

### 1. Configurar recursos

En el equipo de pruebas, WSL2 debe disponer de al menos 16 GB. Comprueba:

```bash
free -h
docker stats --no-stream
```

Configura en `infra/.env`:

```env
OLLAMA_IMAGE=ollama/ollama:latest
OLLAMA_MODEL=qwen2.5-coder:3b
OLLAMA_MEMORY_LIMIT=7g
OLLAMA_CPUS=3.0
```

Tras descargar la imagen, sustituye `latest` por el digest mostrado por:

```bash
docker pull ollama/ollama:latest
docker image inspect ollama/ollama:latest \
  --format '{{index .RepoDigests 0}}'
```

### 2. Aplicar la migración

Si PostgreSQL ya tiene datos, los scripts de inicialización no se repiten.
Aplica una sola vez:

```bash
cd /opt/devsecops-lab/platform/devsecops_platform/infra

docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  exec -T postgres sh -c \
  'PGPASSWORD="$(cat /run/secrets/postgres_owner_password)" exec psql \
  -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
  < postgres/migrations/003-ai-recommendations.sql

docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  exec -T postgres sh -c \
  'PGPASSWORD="$(cat /run/secrets/postgres_owner_password)" exec psql \
  -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
  < postgres/migrations/005-ai-triage-assessments.sql

docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  exec -T postgres sh -c \
  'PGPASSWORD="$(cat /run/secrets/postgres_owner_password)" exec psql \
  -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
  < postgres/migrations/006-sca-ai-triage-by-fingerprint.sql

docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  exec -T postgres sh -c \
  'PGPASSWORD="$(cat /run/secrets/postgres_owner_password)" exec psql \
  -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
  < postgres/migrations/007-sca-nvd-ai-context.sql
```

Comprueba la tabla y sus privilegios:

```bash
docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  exec postgres sh -c \
  'PGPASSWORD="$(cat /run/secrets/postgres_owner_password)" exec psql \
  -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -c "\dp ai_recommendation" -c "\dp ai_triage_assessment"'
```

### 3. Descargar el modelo

El override `docker-compose.ai.dev.yml` añade temporalmente una red con salida
solo para descargar imagen y modelo:

```bash
docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  -f docker-compose.ai.yml \
  -f docker-compose.ai.dev.yml \
  pull ollama

docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  -f docker-compose.ai.yml \
  -f docker-compose.ai.dev.yml \
  up -d ollama

docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  -f docker-compose.ai.yml \
  -f docker-compose.ai.dev.yml \
  exec ollama sh -c 'ollama pull "$OLLAMA_MODEL"'
```

### 4. Arrancar la plataforma con IA aislada

Recrea sin el override de descarga. Ollama quedará únicamente en la red
interna `cipherbit_ai`:

```bash
docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  -f docker-compose.ai.yml \
  up -d --build --force-recreate backend ollama frontend
```

Verifica modelo y conectividad desde el backend:

```bash
docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  -f docker-compose.ai.yml \
  exec backend python -m app.verify_ollama
```

Comprueba que Ollama no publica puertos:

```bash
docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  -f docker-compose.ai.yml \
  ps

docker port cipherbit-ollama-1
```

La segunda orden no debe mostrar ningún puerto.

### 5. Flujo de generación

Desde el detalle de un hallazgo SAST abre `Recomendación IA` y pulsa
`Generar recomendación`. El backend recupera desde GitLab el fichero exacto del
commit analizado y utiliza Tree-sitter para localizar la función C/C++ que
contiene la línea del hallazgo. Solo esa función acotada se incorpora al prompt.
Si el fichero no es compatible, la línea no pertenece a una función, el árbol
sintáctico contiene errores o la función supera el límite configurado, se usa
una ventana reducida alrededor del hallazgo.

Desde el detalle de un hallazgo SCA abre `Triaje IA` y pulsa
`Generar triaje asistido`. El backend construye un contexto local con la
identidad y versión del componente, inclusión en build/runtime, fase, tipo de
match, vulnerabilidad, evidencia estructurada de Grype y configuraciones NVD
recuperadas del índice inmutable del bundle. El servicio no envía
`component_source_evidence`, `artifact.evidence`, SBOM ni informes completos.
La salida propone `probable_true_positive`,
`probable_false_positive` o `needs_review`, con justificación, hechos de
soporte y contradictorios, suposiciones, incertidumbres y comprobaciones para
el analista. No actualiza el estado del hallazgo.

La extracción admite `.c`, `.cc`, `.cpp`, `.cxx`, `.hh`, `.hpp`, `.hxx` y
cabeceras `.h`, para las que se prueban las gramáticas de C y C++. Tree-sitter
solo analiza sintaxis: no compila ni ejecuta el código, no crea ficheros
temporales y no necesita montar el repositorio.

Los límites de seguridad son:

```env
# Máximo enviado al modelo, tanto para función completa como para fallback.
AI_MAX_SOURCE_CHARS=12000
# Tamaño máximo del fichero que se permite analizar sintácticamente.
AI_MAX_SOURCE_FILE_BYTES=2000000
```

El fichero completo se mantiene únicamente en memoria durante la petición para
construir el árbol sintáctico. Ollama recibe el contexto seleccionado, no el
repositorio ni el fichero completo. El backend calcula el SHA-256 del contexto
enviado. PostgreSQL guarda la salida estructurada, modelo, versión del prompt,
hash, commit, tokens y duración. El código fuente y el prompt completo no se
almacenan ni se escriben en logs.

La imagen del backend contiene las versiones fijadas de `tree-sitter`,
`tree-sitter-c` y `tree-sitter-cpp`. En el host aislado no se descargan
gramáticas ni dependencias durante la ejecución: la imagen debe construirse en
el entorno conectado y transportarse ya verificada junto con el resto de
imágenes.

### 6. Transportar modelos al host aislado

En desarrollo, exporta el volumen y calcula su hash:

```bash
docker run --rm \
  -v cipherbit_ollama_models:/models:ro \
  -v "$PWD":/backup \
  python:3.11-slim \
  tar -C /models -czf /backup/ollama-models.tgz .

sha256sum ollama-models.tgz > ollama-models.tgz.sha256
```

En el host aislado, después de verificar el hash:

```bash
sha256sum -c ollama-models.tgz.sha256
docker volume create cipherbit_ollama_models

docker run --rm \
  -v cipherbit_ollama_models:/models \
  -v "$PWD":/backup:ro \
  python:3.11-slim \
  tar -C /models -xzf /backup/ollama-models.tgz
```

Arranca usando base, IA y offline:

```bash
docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.ai.yml \
  -f docker-compose.offline.yml \
  -f docker-compose.ai.offline.yml \
  up -d
```

En el host aislado usa imágenes por digest. No incluyas
`docker-compose.ai.dev.yml`, porque habilita la red temporal de descarga.

### Despliegue del triaje SCA verificable v4

La evaluacion SCA calcula en el backend la compatibilidad CPE, los limites de
version y el arbol NVD antes de invocar Ollama. La interfaz muestra por separado
los hechos calculados, la interpretacion asistida y las comprobaciones humanas.

Configura:

```env
AI_TRIAGE_PROMPT_VERSION=sca-nvd-v4
```

No existe una migracion nueva posterior a
`007-sca-nvd-ai-context.sql`. Despliega backend y frontend juntos:

```bash
docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  -f docker-compose.ai.yml \
  up -d --build --force-recreate backend frontend
```

Las evaluaciones anteriores permanecen como historial, pero no se reutilizan
porque difieren el prompt y el hash del contexto. La nueva evaluacion se genera
bajo demanda desde el Drawer SCA o mediante el endpoint `POST` existente. No es
necesario borrar filas ni modificar `finding_triage`.

### Acceso local con pgAdmin

`docker-compose.dev.yml` publica PostgreSQL exclusivamente en
`127.0.0.1:5432`. Esto permite usar pgAdmin o `psql` desde el host de desarrollo
sin exponer la base de datos a la LAN. Los Compose base y offline no publican
este puerto.

El override conecta PostgreSQL a `postgres_dev_access`, una red puente usada
solo en desarrollo. Es necesaria porque las redes `database` e `ingestion` son
internas y Docker no publica puertos de un contenedor conectado exclusivamente
a redes internas. PostgreSQL conserva ambas redes internas para comunicarse con
backend e ingestor.

Configura pgAdmin para consultas habituales:

```text
Host: 127.0.0.1
Port: 5432
Maintenance database: cipherbit
Username: cipherbit_backend
Password: contenido de infra/secrets/backend_db_password.txt
```

`cipherbit_backend` puede leer todas las tablas, pero tambien modificar las
tres tablas manuales de la aplicacion. No guardes la contraseña en pgAdmin si
el equipo es compartido. Usa `cipherbit_owner` solamente para migraciones o
administracion deliberada.

Comprueba el bind:

```bash
sudo ss -lntp | grep '127.0.0.1:5432'
docker port cipherbit-postgres-1
```

Puedes cambiar el puerto local sin alterar PostgreSQL:

```env
POSTGRES_DEV_BIND_ADDRESS=127.0.0.1
POSTGRES_DEV_PORT=55432
```

En ese caso pgAdmin debe conectarse a `127.0.0.1:55432`.

Para volver a aislar PostgreSQL sin perder datos, recrea los servicios sin el
override de desarrollo:

```bash
docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  down

docker compose \
  --env-file .env \
  -f docker-compose.yml \
  up -d
```

No añadas `5432:5432` al Compose base y no cambies el bind a `0.0.0.0`.

Verifica la conectividad y lectura de la API del proyecto GitLab:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  exec backend python -m app.verify_gitlab
```

La escritura se valida cuando el primer hallazgo SCA elegible crea o actualiza
una issue. GitLab tambien proporciona el fichero y commit de las evidencias
SAST.

## Roles PostgreSQL

- `cipherbit_owner`: crea esquema y aplica migraciones.
- `cipherbit_backend`: lectura global y escritura en las tres tablas manuales.
- `cipherbit_ingestor`: lectura global e insercion/actualizacion de resultados.

El ingestor no puede borrar filas. Ningun contenedor de aplicacion recibe la
clave del propietario. Se revoca `CREATE` sobre `public` y el acceso por defecto
al database.

Los scripts de `/docker-entrypoint-initdb.d` solo se ejecutan con un volumen
vacio. Para adoptar estos roles en un entorno de desarrollo con datos
descartables:

```bash
cd infra
docker compose down
docker volume rm cipherbit_postgres_data
bash prepare-secret-permissions.sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

No borres el volumen en produccion. Alli debes respaldar y aplicar una migracion
SQL revisada usando la cuenta propietaria.

Para volúmenes ya existentes, incorpora la evidencia JSONB de artefactos con:

```bash
docker compose \
  --env-file .env \
  -f docker-compose.yml \
  -f docker-compose.dev.yml \
  exec -T postgres sh -c \
  'PGPASSWORD="$(cat /run/secrets/postgres_owner_password)" exec psql \
  -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
  < postgres/migrations/004-artifact-evidence.sql
```

El ingestor guarda en `artifact.evidence` un sobre JSONB versionado para
informes JSON y texto UTF-8. Los binarios, corpus, firmware y comprimidos
mantienen únicamente metadatos, hash y `storage_uri`. Los campos `Secret` y
`Match` de Gitleaks se redactan antes de persistir el informe.

El backend solo permite descargar desde el dashboard las evidencias principales
incluidas en su catálogo por técnica. La respuesta se reconstruye desde JSONB,
no lee `storage_uri`, no expone rutas internas y registra únicamente los
identificadores de ejecución, artefacto y técnica.

Antes de confiar en la extensión, el ingestor inspecciona la cabecera mediante
firmas binarias conocidas (`magic numbers`) y rechaza ejecutables, archivos
comprimidos, TAR, PDF, imágenes, SQLite y bytecode Java aunque tengan nombre
`.json`, `.log` o `.txt`. Esta comprobación se combina con validación positiva:
el JSON debe parsearse correctamente y el texto debe ser UTF-8 sin bytes NUL.

## Jenkins

Configura estas credenciales:

- `devsecops-ingestor-db-password`: `Secret file`, mismo valor que
  `ingestor_db_password.txt`.
- `devsecops-jenkins-webhook-token`: `Secret file`, mismo valor que
  `jenkins_webhook_token.txt`.
- `coverity-license`: `Secret file`.

Propiedades globales:

```text
DEVSECOPS_API_BASE_URL=http://127.0.0.1:3000/api/v1
DEVSECOPS_API_CONTAINER_BASE_URL=http://backend:8000/api/v1
INGESTOR_IMAGE=cipherbit-ingestor:local
DEVSECOPS_DOCKER_NETWORK=cipherbit_ingestion
```

Los stages SCA y monitoring que necesitan consultar la API se conectan a la
red interna `cipherbit_jenkins_api`. Esta red solo proporciona acceso directo
al backend; no requiere publicar el puerto 8000 ni ampliar el bind local del
frontend. La red se crea al recrear el servicio backend con Docker Compose.

El UID/GID `101:103` usado por los agentes debe poder escribir en
`/opt/devsecops-lab/artifacts` y `/opt/devsecops-lab/monitoring`. No concedas
permisos globales `777`.

Los scripts operativos se ejecutan desde el checkout versionado de la
plataforma en `/opt/devsecops-lab/platform/devsecops_platform/scripts`. No
mantengas copias manuales en `/opt/devsecops-lab/bin`.

La programación de monitorización pertenece exclusivamente al job Jenkins.
No configures cron adicionales ni timers de systemd para importar bundles,
reanalisar SBOM o aplicar retención.

## Host aislado

Las cuatro imagenes (`postgres`, `backend`, `frontend`, `ingestor`) deben llegar
ya construidas, analizadas, firmadas o verificadas y cargadas localmente. Usa
referencias inmutables:

```bash
cd infra
docker compose -f docker-compose.yml -f docker-compose.offline.yml up -d
```

`pull_policy: never` impide descargas accidentales. Antes de publicar
`FRONTEND_BIND_ADDRESS` fuera de loopback, coloca autenticacion y TLS delante:
la aplicacion todavia no implementa control de acceso de usuarios.

## Riesgos que siguen siendo estructurales

- Un usuario Jenkins con acceso al daemon Docker equivale practicamente a root
  en el host. Limita quien puede modificar o ejecutar jobs y considera un
  daemon rootless o agentes aislados.
- Los Jenkinsfiles y scripts del repositorio son codigo ejecutable. No ejecutes
  pull requests no confiables con credenciales ni acceso al laboratorio.
- EMBA conserva temporalmente su ejecucion en el host Jenkins actual mediante
  `agent any` y usa `sudo`. Esto mantiene compatibilidad operativa, pero es un
  riesgo alto: limita estrictamente quien modifica o ejecuta el pipeline y no
  analices ramas no confiables. La evolucion prevista es un agente dedicado
  `emba-isolated` con un wrapper y `sudoers` restringido.
- Sin autenticacion de usuarios, el bind seguro es `127.0.0.1`. Una red aislada
  reduce exposicion, pero no sustituye autenticacion, autorizacion ni TLS.
