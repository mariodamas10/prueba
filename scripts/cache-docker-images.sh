#!/usr/bin/env bash
# Pull Docker base images from the public internet and save them as .tar archives
# for transfer to the air-gapped server.
# Run this script on a NETWORKED machine before the initial air-gapped deployment.
set -euo pipefail

OUTPUT_DIR="${1:-/tmp/cipherbit-images}"
mkdir -p "${OUTPUT_DIR}"

IMAGES=(
  "python:3.12-slim"
  "node:20-alpine"
  "nginx:alpine"
)

for IMAGE in "${IMAGES[@]}"; do
  SAFE_NAME="${IMAGE//:/-}"
  SAFE_NAME="${SAFE_NAME//\//-}"
  OUT="${OUTPUT_DIR}/${SAFE_NAME}.tar"

  echo "[docker] Pulling ${IMAGE} ..."
  docker pull "${IMAGE}"

  echo "[docker] Saving to ${OUT} ..."
  docker save "${IMAGE}" -o "${OUT}"
  echo "[docker] Saved: ${OUT} ($(du -sh "${OUT}" | cut -f1))"
done

echo ""
echo "All images saved to ${OUTPUT_DIR}/"
echo "Transfer this directory to the air-gapped server, then:"
echo "  docker load -i <image>.tar"
echo "  docker tag <image> registry.internal:5000/<image>"
echo "  docker push registry.internal:5000/<image>"
