#!/usr/bin/env bash
# Propósito: construir la imagen backend usando exclusivamente registry y PyPI internos.
# Entradas: REGISTRY, BUILD_NUMBER, PIP_INDEX_URL y PIP_TRUSTED_HOST.
# Salidas: imagen etiquetada localmente para posterior push al registry interno.
# Error: cualquier fallo de Docker o del mirror interno aborta el stage.
set -euo pipefail

REGISTRY="${REGISTRY:-registry.internal:5000}"
TAG="${BUILD_NUMBER:-local}"
IMAGE="${REGISTRY}/cipherbit-appsec-backend:${TAG}"
PYTHON_IMAGE="${PYTHON_IMAGE:-${REGISTRY}/python:3.11-slim}"

echo "[backend] Building ${IMAGE}"
docker build \
  --network=host \
  --build-arg PYTHON_IMAGE="${PYTHON_IMAGE}" \
  --build-arg PIP_INDEX_URL="${PIP_INDEX_URL:-http://pypi.internal/simple/}" \
  --build-arg PIP_TRUSTED_HOST="${PIP_TRUSTED_HOST:-pypi.internal}" \
  -t "${IMAGE}" \
  backend/

echo "[backend] Build complete: ${IMAGE}"
