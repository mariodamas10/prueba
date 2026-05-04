#!/usr/bin/env bash
# Build the ingestor Docker image against the internal registry.
# No outbound network access is expected.
set -euo pipefail

REGISTRY="${REGISTRY:-registry.internal:5000}"
TAG="${BUILD_NUMBER:-local}"
IMAGE="${REGISTRY}/cipherbit-ingestor:${TAG}"

echo "[ingestor] Building ${IMAGE}"
docker build \
  --network=host \
  --build-arg PIP_INDEX_URL="${PIP_INDEX_URL:-http://pypi.internal/simple/}" \
  --build-arg PIP_TRUSTED_HOST="pypi.internal" \
  -t "${IMAGE}" \
  ingestor/

echo "[ingestor] Build complete: ${IMAGE}"
