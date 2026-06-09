#!/usr/bin/env bash
# Propósito: precargar dependencias npm del frontend para un mirror o caché offline.
# Entradas: directorio destino opcional como primer argumento.
# Salidas: caché npm reutilizable en OUTPUT_DIR.
# Restricción: se ejecuta en una máquina con red antes de transferir artefactos al air-gap.
set -euo pipefail

OUTPUT_DIR="${1:-/tmp/cipherbit-npm-cache}"
mkdir -p "${OUTPUT_DIR}"

FRONTEND_DIR="frontend"

if [[ ! -f "${FRONTEND_DIR}/package-lock.json" ]]; then
  # El lockfile es obligatorio para garantizar reproducibilidad en el entorno aislado.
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
