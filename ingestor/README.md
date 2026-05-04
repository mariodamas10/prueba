# ingestor

Vulnerability data ingestor service for CipherBit.

## Overview

TODO: describe what this service ingests and from which internal sources.

## Offline build

```bash
# On a networked machine – generate the lockfile:
pip-compile --generate-hashes pyproject.toml -o requirements.txt.lock

# On the air-gapped server – build via internal mirror:
docker build \
  --build-arg PIP_INDEX_URL=http://pypi.internal/simple/ \
  --build-arg PIP_TRUSTED_HOST=pypi.internal \
  -t registry.internal:5000/cipherbit-ingestor:latest .
```

## Local dev (networked machine only)

```bash
pip install -e ".[dev]"
pytest
```
