# Despliegue con Docker Compose

La plataforma permanente contiene tres servicios:

- `frontend`: build estatico servido por Nginx; unico puerto publicado.
- `backend`: FastAPI privada, accesible desde Nginx.
- `postgres`: base persistente en una red Docker interna.

El ingestor no es un servicio permanente. Jenkins crea un contenedor efimero,
lo conecta a la red exclusiva `cipherbit_ingestion` y lo elimina al finalizar.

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
