# DevSecOps Visualization Backend

Backend FastAPI read-only para consultar los datos persistidos por el microservicio `ingestor`.
No crea tablas, no ejecuta migraciones, no lanza pipelines y no modifica datos.

## Requisitos

- Python 3.11 o superior.
- PostgreSQL con el esquema `schema_v45.sql` ya aplicado por fuera de esta API.

## Configuracion

```bash
cd backend
cp .env.example .env
```

Edita `DEVSECOPS_DB_DSN` en `.env`:

```env
DEVSECOPS_DB_DSN=postgresql+psycopg://mdamas:password@localhost:5432/devsecops_prototype
API_TITLE=DevSecOps Visualization API
API_VERSION=0.1.0
CORS_ORIGINS=http://localhost:5173,http://localhost:3000
```

El prefijo `postgresql+psycopg://` es intencionado: esta API usa `psycopg` v3.
No uses `postgresql://`, porque SQLAlchemy lo interpreta como el driver antiguo `psycopg2`.

## Instalacion local

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
```

## Ejecucion en WSL Debian

Si PostgreSQL y Jenkins estan levantados dentro de WSL Debian, es recomendable ejecutar tambien
este backend dentro de WSL. Asi la API puede conectar con PostgreSQL usando `localhost:5432`
sin depender de la red entre Windows y WSL.

Instala los paquetes base:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
```

Comprueba la version de Python:

```bash
python3 --version
```

El backend requiere Python 3.11 o superior.

Crea el entorno virtual e instala dependencias:

```bash
cd /opt/devsecops-lab/platform/devsecops_platform/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Configura el fichero `.env`:

```bash
cp .env.example .env
nano .env
```

Ejemplo de configuracion:

```env
DEVSECOPS_DB_DSN=postgresql+psycopg://mdamas:password@localhost:5432/devsecops_prototype
API_TITLE=DevSecOps Visualization API
API_VERSION=0.1.0
CORS_ORIGINS=http://localhost:5173,http://localhost:3000
```

El prefijo `postgresql+psycopg://` es obligatorio en este backend porque SQLAlchemy
debe usar el driver `psycopg` v3. No uses `postgresql://`, ya que SQLAlchemy lo interpreta
como el driver antiguo `psycopg2`.

Antes de arrancar la API, comprueba que PostgreSQL esta disponible:

```bash
sudo service postgresql status
pg_isready
psql -h localhost -U mdamas -d devsecops_prototype
```

Arranca el backend:

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Desde el navegador de Windows puedes abrir:

```text
http://localhost:8000/docs
http://localhost:8000/api/v1/health
```

Tambien puedes probar desde WSL:

```bash
curl http://localhost:8000/api/v1/health
```

Si `/docs` carga pero `/api/v1/health` devuelve `503`, la API ha arrancado correctamente
y el problema esta en la conexion a PostgreSQL: DSN, credenciales, base de datos, servicio
PostgreSQL o permisos de acceso.

## Ejecucion

```bash
uvicorn app.main:app --reload
```

Endpoints utiles:

- `http://localhost:8000/docs`
- `http://localhost:8000/api/v1/health`
- `http://localhost:8000/openapi.json`

## Tests

```bash
pytest
```

Los tests minimos no requieren una base de datos real: el healthcheck usa un override de sesion.

## Docker

```bash
docker build -t devsecops-visualization-backend .
docker run --rm -p 8000:8000 --env-file .env devsecops-visualization-backend
```
