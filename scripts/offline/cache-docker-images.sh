#!/usr/bin/env bash
# Propósito: exportar imágenes base Docker necesarias para la primera carga offline.
# Entradas: directorio destino opcional como primer argumento.
# Salidas: archivos .tar que deben transferirse y cargarse en el registry interno.
# Restricción: se ejecuta en una máquina con red; no usa credenciales del entorno aislado.
set -euo pipefail

OUTPUT_DIR="${1:-/tmp/cipherbit-images}"
mkdir -p "${OUTPUT_DIR}"

IMAGES=(
  "python:3.11-slim"
  "node:20-alpine"
  "nginx:alpine"
  "postgres:16-alpine"
)

for IMAGE in "${IMAGES[@]}"; do
  # Se genera un nombre de fichero estable evitando caracteres no válidos en rutas.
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
