#!/usr/bin/env bash
# Build the backend Docker image against the internal registry.
set -euo pipefail

REGISTRY="${REGISTRY:-registry.internal:5000}"
TAG="${BUILD_NUMBER:-local}"
IMAGE="${REGISTRY}/cipherbit-backend:${TAG}"

echo "[backend] Building ${IMAGE}"
docker build \
  --network=host \
  --build-arg PIP_INDEX_URL="${PIP_INDEX_URL:-http://pypi.internal/simple/}" \
  --build-arg PIP_TRUSTED_HOST="pypi.internal" \
  -t "${IMAGE}" \
  backend/

echo "[backend] Build complete: ${IMAGE}"
