#!/usr/bin/env bash
# Propósito: construir la imagen frontend usando registry y mirror npm internos.
# Entradas: REGISTRY, BUILD_NUMBER y NPM_REGISTRY.
# Salidas: imagen etiquetada localmente para posterior push al registry interno.
# Error: cualquier fallo de Docker, npm ci o build TypeScript aborta el stage.
set -euo pipefail

REGISTRY="${REGISTRY:-registry.internal:5000}"
TAG="${BUILD_NUMBER:-local}"
IMAGE="${REGISTRY}/cipherbit-appsec-frontend:${TAG}"
NODE_IMAGE="${NODE_IMAGE:-${REGISTRY}/node:20-alpine}"
NGINX_IMAGE="${NGINX_IMAGE:-${REGISTRY}/nginx:alpine}"

echo "[frontend] Building ${IMAGE}"
docker build \
  --network=host \
  --build-arg NODE_IMAGE="${NODE_IMAGE}" \
  --build-arg NGINX_IMAGE="${NGINX_IMAGE}" \
  --build-arg NPM_REGISTRY="${NPM_REGISTRY:-http://npm.internal/}" \
  -t "${IMAGE}" \
  frontend/

echo "[frontend] Build complete: ${IMAGE}"
