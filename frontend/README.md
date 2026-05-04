# frontend

Web UI for CipherBit.

## Overview

TODO: describe the frontend framework and design system used.

## Offline build

```bash
# On a networked machine – generate the lockfile:
npm install
# Commit the generated package-lock.json.

# On the air-gapped server:
docker build \
  --build-arg NPM_REGISTRY=http://npm.internal/ \
  -t registry.internal:5000/cipherbit-frontend:latest .
```
