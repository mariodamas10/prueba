#!/usr/bin/env bash
# Download all pip packages listed in requirements.txt.lock files to a local directory
# for transfer to the air-gapped server / internal PyPI mirror.
# Run this script on a NETWORKED machine.
set -euo pipefail

OUTPUT_DIR="${1:-/tmp/cipherbit-pip-packages}"
mkdir -p "${OUTPUT_DIR}"

LOCKFILES=(
  "ingestor/requirements.txt.lock"
  "backend/requirements.txt.lock"
)

for LOCKFILE in "${LOCKFILES[@]}"; do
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
