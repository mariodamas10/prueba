# frontend

Web UI for Cipherbit AppSec.

## Overview

React + Vite + TypeScript frontend for the DevSecOps visualization console.

Current screens:

- Overview: execution summary from `GET /api/v1/executions/{execution_id}/summary`.
- SAST: finding filters and paginated table from `GET /api/v1/executions/{execution_id}/findings/sast`.

The UI uses typed API clients plus local fallback data based on the PostgreSQL export from 2026-05-07, so the first skeleton remains browsable while the backend is offline.

## Development

```bash
npm install
npm run dev
npm run build
```

By default, Vite proxies `/api` to `http://localhost:8000`. For another backend URL:

```bash
VITE_API_BASE_URL=http://localhost:8000/api/v1 npm run dev
```

## Offline build

```bash
# On a networked machine – generate the lockfile:
npm install
# Commit the generated package-lock.json.

# On the air-gapped server:
docker build \
  --build-arg NPM_REGISTRY=http://npm.internal/ \
  -t registry.internal:5000/cipherbit-appsec-frontend:latest .
```
