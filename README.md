# Cipherbit AppSec

A DevSecOps platform for continuous vulnerability management,
designed to operate on an **isolated local network (air-gapped)**.

## Services

| Service    | Description                              | Language |
|------------|------------------------------------------|----------|
| `ingestor` | Ingests vulnerability data from sources  | Python   |
| `backend`  | REST API and business logic              | Python   |
| `frontend` | Web UI                                   | Node.js  |

## Repository layout

```
cipherbit/
├── ci/                   # Jenkins pipeline and build scripts
├── ingestor/             # Vulnerability ingestor service
├── backend/              # API backend service
├── frontend/             # Web frontend
├── infra/                # Docker Compose files, mirror configs, k8s manifests
├── docs/
│   ├── adr/              # Architecture Decision Records
│   ├── OFFLINE-SETUP.md  # Air-gapped deployment guide  ← read first
│   └── DEPENDENCIES.md   # Full dependency inventory
└── scripts/              # CI, monitoring, integration and offline utilities
```

## Getting started (air-gapped server)

El despliegue Compose actual de la interfaz de visualizacion incluye
`frontend`, `backend` y `postgres`. Consulta [infra/README.md](infra/README.md)
para preparar secretos, construir las imagenes y arrancar los servicios.

```bash
cd infra
docker compose -f docker-compose.yml -f docker-compose.offline.yml up
```

See [docs/OFFLINE-SETUP.md](docs/OFFLINE-SETUP.md) for the full pre-cache procedure.

## Documentación del código

Consulta [docs/CODE-DOCUMENTATION.md](docs/CODE-DOCUMENTATION.md) para una descripción formal en
español del `ingestor`, el `backend`, el `frontend`, los scripts de automatización, el flujo de
datos y los contratos de extensión.

## CI

The Jenkins pipeline is defined in [ci/Jenkinsfile](ci/Jenkinsfile).
All builds reference `registry.internal:5000` and `pypi.internal` / `npm.internal` —
no outbound internet access is required or expected.

## Pre-commit hooks

```bash
# Install pre-commit (offline binary must be available)
pip install pre-commit
pre-commit install --hook-type commit-msg
pre-commit install
```

All hooks are local — no external downloads occur at hook runtime.
