#!/usr/bin/env bash
set -euo pipefail

PROJECT_CONFIG_PATH="${PROJECT_CONFIG:-.devsecops/project.env}"
if [ -f "${PROJECT_CONFIG_PATH}" ]; then
  set -a
  # shellcheck disable=SC1090
  source "${PROJECT_CONFIG_PATH}"
  set +a
fi

PROJECT="${PROJECT_NAME:?PROJECT_NAME is required}"
BUILD_ID="${BUILD_NUMBER:-manual}"
RESULTS_DIR="${RESULTS:-results}"
DEST="${LAB:?LAB is required}/artifacts/${PROJECT}/${BUILD_ID}"
TMP="${DEST}.tmp"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
METADATA_SCRIPT="${DEVSECOPS_METADATA_SCRIPT:-${SCRIPT_DIR}/generate-etl-metadata.py}"

if [ "${RUN_SCA:-true}" != "true" ]; then
  export SOURCE_SBOM_REQUIRED=false
  export MANUAL_MANIFEST_REQUIRED=false
fi

test -d "${RESULTS_DIR}"
test -f "${METADATA_SCRIPT}"

rm -rf "${TMP}"
mkdir -p "${TMP}/metadata" "${TMP}/raw"
cp -a "${RESULTS_DIR}" "${TMP}/raw/results"

python3 "${METADATA_SCRIPT}" \
  --snapshot "${TMP}" \
  --dest "${DEST}" \
  --project "${PROJECT}" \
  --build "${BUILD_ID}" \
  --execution-type "${EXECUTION_TYPE:-ci_pipeline}"

rm -rf "${DEST}"
mv "${TMP}" "${DEST}"

echo "Persisted artifact snapshot: ${DEST}"
