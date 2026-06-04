#!/usr/bin/env bash
# Propósito: descargar paquetes pip fijados para cargarlos posteriormente en el mirror interno.
# Entradas: directorio destino opcional como primer argumento.
# Salidas: ruedas/sdists en OUTPUT_DIR para transferencia física al entorno aislado.
# Restricción: debe ejecutarse en una máquina con red; no debe ejecutarse dentro del air-gap.
set -euo pipefail

OUTPUT_DIR="${1:-/tmp/cipherbit-pip-packages}"
mkdir -p "${OUTPUT_DIR}"

LOCKFILES=(
  "ingestor/requirements.txt.lock"
  "backend/requirements.txt.lock"
)

for LOCKFILE in "${LOCKFILES[@]}"; do
  # Cada lockfile se procesa por separado para permitir despliegues parciales por servicio.
  if [[ ! -f "${LOCKFILE}" ]]; then
    echo "[pip] WARNING: ${LOCKFILE} not found – skipping."
    continue
  fi
  echo "[pip] Downloading packages from ${LOCKFILE} ..."
  pip download \
    --no-deps \
    --dest "${OUTPUT_DIR}" \
    -r "${LOCKFILE}"
done

echo ""
echo "All packages saved to ${OUTPUT_DIR}/"
echo "Transfer to the air-gapped server and load into your PyPI mirror (devpi/Nexus/Artifactory)."
echo "Or install directly with: pip install --no-index --find-links=${OUTPUT_DIR}/ <package>"
