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

## Instalacion local

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
```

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
