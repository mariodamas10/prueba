#!/usr/bin/env bash
set -euo pipefail

RUN_ID="${BUILD_NUMBER:-manual}"
LAB_ROOT="${LAB:?LAB is required}"
PROJECT="${TARGET_PROJECT:?TARGET_PROJECT is required}"
RUN_ROOT="${LAB_ROOT}/monitoring/${PROJECT}/runs/${RUN_ID}"
ETL_ROOT="${RUN_ROOT}/etl"
RUN_METADATA="${RUN_ROOT}/metadata"
ARTIFACTS_ROOT="${LAB_ROOT}/artifacts/${PROJECT}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
METADATA_SCRIPT="${DEVSECOPS_METADATA_SCRIPT:-${SCRIPT_DIR}/../ci/generate-etl-metadata.py}"
MANUAL_MANIFEST_EXPORTER="${DEVSECOPS_MANUAL_MANIFEST_EXPORTER:-${SCRIPT_DIR}/../catalog/export-manual-manifest.py}"
PRINT_LIMIT="${PREPARE_REANALYSIS_PRINT_LIMIT:-240}"
VULN_BUNDLE_LOCK="${LAB_ROOT}/imports/.vuln-bundle-import.lock"

case "${PROJECT}" in
  .*|*..*|*[!A-Za-z0-9._-]*)
    echo "TARGET_PROJECT must be a simple path segment" >&2
    exit 2
    ;;
esac

case "${REEVALUATE_SCOPE:-all}" in
  latest|all) ;;
  *)
    echo "REEVALUATE_SCOPE must be latest or all" >&2
    exit 2
    ;;
esac

mkdir -p "$(dirname "${VULN_BUNDLE_LOCK}")"
exec 8>"${VULN_BUNDLE_LOCK}"
flock -s 8
export GRYPE_DB_CACHE_DIR="${LAB_ROOT}/vuln-dbs/grype"

export_latest_manual_manifest() {
  local out_dir="$1"
  local original_build="$2"
  local ui_manual_manifest="${out_dir}/sca/manual-manifest.ui.cdx.json"
  local ui_manual_count

  if [ -z "${DEVSECOPS_API_BASE_URL:-}" ]; then
    return 1
  fi

  export NO_PROXY="${NO_PROXY:+${NO_PROXY},}localhost,127.0.0.1,::1"
  export no_proxy="${no_proxy:+${no_proxy},}localhost,127.0.0.1,::1"

  if python3 "${MANUAL_MANIFEST_EXPORTER}" \
    --api-base-url "${DEVSECOPS_API_BASE_URL}" \
    --project-name "${PROJECT_DB_NAME:-${PROJECT}}" \
    --output "${ui_manual_manifest}"; then
    ui_manual_count="$(python3 - "${ui_manual_manifest}" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
print(len(json.loads(path.read_text(encoding="utf-8")).get("components", [])))
PY
    )"
    if [ "${ui_manual_count}" -gt 0 ]; then
      mv "${ui_manual_manifest}" "${out_dir}/sca/manual-manifest.cdx.json"
      echo "Using latest UI manual component catalog with ${ui_manual_count} components for ${original_build}."
      return 0
    fi

    rm -f "${ui_manual_manifest}" "${out_dir}/sca/manual-manifest.cdx.json"
    echo "Latest UI manual component catalog is empty for ${original_build}; skipping manual manifest analysis."
    return 1
  fi

  rm -f "${ui_manual_manifest}" "${out_dir}/sca/manual-manifest.cdx.json"
  echo "WARNING: UI manual component export failed for ${original_build}; skipping manual manifest analysis."
  return 1
}

copy_bundle_manifest() {
  local run_snapshot="$1"
  local out_dir="$2"

  if [ ! -s "${RUN_METADATA}/current-bundle-manifest.json" ]; then
    return 0
  fi

  cp "${RUN_METADATA}/current-bundle-manifest.json" "${run_snapshot}/metadata/current-bundle-manifest.json"
  cp "${RUN_METADATA}/current-bundle-manifest.json" "${out_dir}/current-bundle-manifest.json"
  cp "${RUN_METADATA}/current-bundle-manifest.json" "${out_dir}/metadata/current-bundle-manifest.json"
  cp "${RUN_METADATA}/current-bundle-manifest.json" "${out_dir}/metadata/vulnerability-bundle.json"
  cp "${RUN_METADATA}/current-bundle-manifest.json" "${out_dir}/sca/current-bundle-manifest.json"
  cp "${RUN_METADATA}/current-bundle-manifest.json" "${out_dir}/sca/vulnerability-bundle.json"
}

run_grype_reanalysis() {
  local out_dir="$1"
  local original_build="$2"

  grype db status -o json > "${out_dir}/sca/grype-db-status.json" || true
  [ ! -s "${out_dir}/sca/sbom-source.cyclonedx.json" ] \
    || grype "sbom:${out_dir}/sca/sbom-source.cyclonedx.json" -o json --file "${out_dir}/sca/grype-source.json"
  [ ! -s "${out_dir}/sca/manual-manifest.cdx.json" ] \
    || grype "sbom:${out_dir}/sca/manual-manifest.cdx.json" -o json --file "${out_dir}/sca/grype-manual-manifest.json" \
    || echo "WARNING: manual manifest analysis failed for ${original_build}; continuing without blocking the pipeline."
  [ ! -s "${out_dir}/emba/SBOM/EMBA_cyclonedx_sbom.json" ] \
    || grype "sbom:${out_dir}/emba/SBOM/EMBA_cyclonedx_sbom.json" -o json --file "${out_dir}/sca/grype-emba.json"
}

generate_offline_metadata() {
  local run_snapshot="$1"
  local original_build="$2"

  SOURCE_SBOM_REQUIRED=false \
  MANUAL_MANIFEST_REQUIRED=false \
  PROJECT_NAME="${PROJECT}" \
  PROJECT_DB_NAME="${PROJECT_DB_NAME}" \
  PROJECT_REPO_URL="${PROJECT_REPO_URL}" \
  PROJECT_BRANCH="${PROJECT_BRANCH:-}" \
  EXECUTION_TYPE=offline_reanalysis \
  python3 "${METADATA_SCRIPT}" \
    --snapshot "${run_snapshot}" \
    --project "${PROJECT}" \
    --build "${original_build}" \
    --execution-type offline_reanalysis
}

test -f "${METADATA_SCRIPT}"
test -f "${MANUAL_MANIFEST_EXPORTER}"

rm -rf "${RUN_ROOT}"
mkdir -p "${ETL_ROOT}" "${RUN_METADATA}"

if [ -s "${LAB_ROOT}/vuln-dbs/current-bundle-manifest.json" ]; then
  cp "${LAB_ROOT}/vuln-dbs/current-bundle-manifest.json" "${RUN_METADATA}/current-bundle-manifest.json"
fi

grype db status -o json > "${RUN_METADATA}/grype-db-status.json" || true

if [ "${REEVALUATE_SCOPE:-all}" = "latest" ]; then
  SNAPSHOTS="$(ls -1dt "${ARTIFACTS_ROOT}"/* 2>/dev/null | head -1 || true)"
else
  SNAPSHOTS="$(find "${ARTIFACTS_ROOT}" -mindepth 1 -maxdepth 1 -type d | sort -V)"
fi

if [ -z "${SNAPSHOTS}" ]; then
  echo "No stored builds found under ${ARTIFACTS_ROOT}"
  exit 0
fi

for SNAPSHOT in ${SNAPSHOTS}; do
  [ -d "${SNAPSHOT}/raw/results" ] || continue

  ORIGINAL_BUILD="$(basename "${SNAPSHOT}")"
  RUN_SNAPSHOT="${ETL_ROOT}/${ORIGINAL_BUILD}"
  SRC="${SNAPSHOT}/raw/results"
  OUT="${RUN_SNAPSHOT}/raw/results"
  META="${RUN_SNAPSHOT}/metadata"
  COPIED=0

  mkdir -p "${OUT}/metadata" "${OUT}/sca" "${OUT}/emba/SBOM" "${META}"
  [ ! -d "${SNAPSHOT}/metadata" ] || cp -a "${SNAPSHOT}/metadata/." "${META}/"

  if [ -s "${SRC}/sca/sbom-source.cyclonedx.json" ]; then
    cp "${SRC}/sca/sbom-source.cyclonedx.json" "${OUT}/sca/sbom-source.cyclonedx.json"
    COPIED=1
  fi

  if [ -s "${SRC}/sca/manual-manifest.cdx.json" ]; then
    cp "${SRC}/sca/manual-manifest.cdx.json" "${OUT}/sca/manual-manifest.cdx.json"
    COPIED=1
  fi

  export_latest_manual_manifest "${OUT}" "${ORIGINAL_BUILD}" && COPIED=1

  if [ -s "${SRC}/emba/SBOM/EMBA_cyclonedx_sbom.json" ]; then
    cp "${SRC}/emba/SBOM/EMBA_cyclonedx_sbom.json" "${OUT}/emba/SBOM/EMBA_cyclonedx_sbom.json"
    COPIED=1
  fi

  copy_bundle_manifest "${RUN_SNAPSHOT}" "${OUT}"

  if [ "${COPIED}" -eq 0 ]; then
    echo "Skipping ${ORIGINAL_BUILD}: no SBOM inventories found."
    rm -rf "${RUN_SNAPSHOT}"
    continue
  fi

  run_grype_reanalysis "${OUT}" "${ORIGINAL_BUILD}"
  generate_offline_metadata "${RUN_SNAPSHOT}" "${ORIGINAL_BUILD}"
done

find "${RUN_ROOT}" -maxdepth 5 -type f | sort | sed -n "1,${PRINT_LIMIT}p" || true
