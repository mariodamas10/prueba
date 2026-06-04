#!/usr/bin/env bash
# Propósito: construir la imagen frontend usando registry y mirror npm internos.
# Entradas: REGISTRY, BUILD_NUMBER y NPM_REGISTRY.
# Salidas: imagen etiquetada localmente para posterior push al registry interno.
# Error: cualquier fallo de Docker, npm ci o build TypeScript aborta el stage.
set -euo pipefail

REGISTRY="${REGISTRY:-registry.internal:5000}"
TAG="${BUILD_NUMBER:-local}"
IMAGE="${REGISTRY}/cipherbit-frontend:${TAG}"

echo "[frontend] Building ${IMAGE}"
docker build \
  --network=host \
  --build-arg NPM_REGISTRY="${NPM_REGISTRY:-http://npm.internal/}" \
  -t "${IMAGE}" \
  frontend/

echo "[frontend] Build complete: ${IMAGE}"
