# backend

REST API backend service for CipherBit.

## Overview

TODO: describe the API surface and authentication model.

## Offline build

```bash
# On a networked machine:
pip-compile --generate-hashes pyproject.toml -o requirements.txt.lock

# On the air-gapped server:
docker build \
  --build-arg PIP_INDEX_URL=http://pypi.internal/simple/ \
  --build-arg PIP_TRUSTED_HOST=pypi.internal \
  -t registry.internal:5000/cipherbit-backend:latest .
```
