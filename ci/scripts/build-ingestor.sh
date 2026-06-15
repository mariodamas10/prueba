#!/usr/bin/env bash
# Propósito: construir la imagen del ingestor contra dependencias Python internas.
# Entradas: REGISTRY, BUILD_NUMBER, PIP_INDEX_URL y PIP_TRUSTED_HOST.
# Salidas: imagen etiquetada localmente para publicación interna.
# Restricción: no se espera acceso saliente a Internet durante el build.
set -euo pipefail

REGISTRY="${REGISTRY:-registry.internal:5000}"
TAG="${BUILD_NUMBER:-local}"
IMAGE="${REGISTRY}/cipherbit-appsec-ingestor:${TAG}"
PYTHON_IMAGE="${PYTHON_IMAGE:-${REGISTRY}/python:3.11-slim}"

echo "[ingestor] Building ${IMAGE}"
docker build \
  --network=host \
  --build-arg PYTHON_IMAGE="${PYTHON_IMAGE}" \
  --build-arg PIP_INDEX_URL="${PIP_INDEX_URL:-http://pypi.internal/simple/}" \
  --build-arg PIP_TRUSTED_HOST="${PIP_TRUSTED_HOST:-pypi.internal}" \
  -t "${IMAGE}" \
  ingestor/

echo "[ingestor] Build complete: ${IMAGE}"
