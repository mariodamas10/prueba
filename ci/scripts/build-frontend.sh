#!/usr/bin/env bash
# Build the frontend Docker image against the internal registry.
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
