#!/usr/bin/env bash
# Download all npm packages listed in frontend/package-lock.json to a local cache
# for transfer to the air-gapped server / internal npm mirror (Verdaccio/Nexus).
# Run this script on a NETWORKED machine.
set -euo pipefail

OUTPUT_DIR="${1:-/tmp/cipherbit-npm-cache}"
mkdir -p "${OUTPUT_DIR}"

FRONTEND_DIR="frontend"

if [[ ! -f "${FRONTEND_DIR}/package-lock.json" ]]; then
  echo "[npm] ERROR: ${FRONTEND_DIR}/package-lock.json not found."
  exit 1
fi

echo "[npm] Downloading packages for ${FRONTEND_DIR} ..."
npm ci \
  --prefix "${FRONTEND_DIR}" \
  --cache "${OUTPUT_DIR}" \
  --prefer-offline

echo ""
echo "npm cache saved to ${OUTPUT_DIR}/"
echo "Transfer to the air-gapped server."
echo "On the server run: npm install --prefer-offline --cache ${OUTPUT_DIR}/"
echo "Or populate your Verdaccio mirror from the cache directory."
