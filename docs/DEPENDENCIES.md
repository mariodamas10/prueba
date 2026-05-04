# Pre-Cached Dependencies

This document lists all artifacts that must be available in the internal mirrors
before the air-gapped CI pipeline can run. Update this file whenever a dependency
is added or removed from any service.

---

## Docker base images

| Image               | Tag      | Used by               | .tar filename              |
|---------------------|----------|-----------------------|----------------------------|
| `python`            | 3.12-slim| ingestor, backend     | `python-3.12-slim.tar`     |
| `node`              | 20-alpine| frontend (build stage)| `node-20-alpine.tar`       |
| `nginx`             | alpine   | frontend (runtime)    | `nginx-alpine.tar`         |

---

## Python packages (pip)

Populate this table from the generated `requirements.txt.lock` files.

| Package      | Pinned version | Service(s)            |
|--------------|----------------|-----------------------|
| *(TODO)*     |                |                       |

---

## Node packages (npm)

Populate this table from `frontend/package-lock.json` once dependencies are added.

| Package      | Pinned version | Service  |
|--------------|----------------|----------|
| *(TODO)*     |                |          |

---

## CI / tooling images

| Image       | Tag    | Used by                  |
|-------------|--------|--------------------------|
| *(TODO)*    |        | Jenkins agent            |

---

## How to update this file

1. Add or change a dependency in `pyproject.toml` / `package.json`.
2. Re-generate the lockfile on a networked machine.
3. Run `cache-pip-deps.sh` / `cache-npm-deps.sh` to download the new package.
4. Transfer to the air-gapped server and load into the mirror.
5. Update the tables above.
