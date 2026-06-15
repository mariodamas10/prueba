# Offline (Air-Gapped) Setup Guide

This document describes how to deploy Cipherbit AppSec on an isolated network with no external connectivity.

---

## Architecture overview

```
[Networked prep machine] ──── USB/transfer ────► [Air-gapped server]
        │                                                │
  pull + cache                                    load from cache
  Docker images                                   run CI (Jenkins)
  pip packages                                    serve internal mirrors
  npm packages
```

---

## 1. Internal service addresses

| Service            | Address                          | Notes                        |
|--------------------|----------------------------------|------------------------------|
| Docker registry    | `registry.internal:5000`         | Docker Registry v2 / Harbor  |
| PyPI mirror        | `http://pypi.internal/simple/`   | Devpi / Nexus / Artifactory  |
| npm mirror         | `http://npm.internal/`           | Verdaccio / Nexus            |
| Git server         | `http://git.internal/`           | Gitea / GitLab               |
| Jenkins            | `http://ci.internal:8080/`       |                              |

Update `/etc/hosts` (or internal DNS) on all servers to resolve these names.

---

## 2. Pre-cache artifacts (run on networked machine)

```bash
# 1. Save Docker base images to .tar archives
bash scripts/offline/cache-docker-images.sh

# 2. Download pip packages for all services
bash scripts/offline/cache-pip-deps.sh

# 3. Download npm packages for the frontend
bash scripts/offline/cache-npm-deps.sh
```

Transfer the output directories to the air-gapped server (USB drive, secure file copy, etc.).

---

## 3. Load artifacts on the air-gapped server

### Docker images

```bash
docker load -i /transfer/images/python-3.12-slim.tar
docker load -i /transfer/images/node-20-alpine.tar
docker load -i /transfer/images/nginx-alpine.tar

# Tag and push to internal registry
docker tag python:3.11-slim registry.internal:5000/python:3.11-slim
docker push registry.internal:5000/python:3.11-slim
# ... repeat for other images
```

### PyPI mirror

```bash
# If using devpi:
devpi-server --start
devpi upload --from-dir /transfer/pip-packages/

# If using a simple file-based server (for fallback):
pip install --no-index --find-links=/transfer/pip-packages/ <package>
```

### npm mirror

```bash
# If using Verdaccio:
# Copy /transfer/npm-packages/ into Verdaccio's storage directory.

# If using a flat cache:
npm install --prefer-offline --cache /transfer/npm-cache/
```

---

## 4. Configure Docker daemon

Edit `/etc/docker/daemon.json` on the air-gapped server:

```json
{
  "insecure-registries": ["registry.internal:5000"],
  "registry-mirrors": ["http://registry.internal:5000"]
}
```

```bash
systemctl restart docker
```

---

## 5. Verify all artifacts are present

```bash
bash scripts/offline/verify-offline.sh
```

Expected output: all checks `[OK]`. Fix any `[MISSING]` items before running the CI pipeline.

---

## 6. Jenkins credential setup

In Jenkins → Manage Credentials, add:

| ID                        | Kind                | Value                              |
|---------------------------|---------------------|------------------------------------|
| `internal-registry-creds` | Username/Password   | Registry username + password/token |

---

## 7. Run the pipeline

```bash
# Trigger via Jenkins UI or:
curl -X POST http://ci.internal:8080/job/cipherbit/build \
     --user admin:<api-token>
```

---

## Troubleshooting

- **`pull access denied`** – image not in internal registry; re-run `cache-docker-images.sh` and push.
- **`pip: Could not find a version`** – package not in PyPI mirror; add to `cache-pip-deps.sh` and re-populate.
- **`npm ERR! 404`** – package not in npm mirror; add to `cache-npm-deps.sh` and re-populate.
- **`verify-offline.sh` failures** – see the script output for which artifact is missing.
