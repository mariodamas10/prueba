#!/usr/bin/env bash
set -euo pipefail

LAB="${LAB:-/opt/devsecops-lab}"
PROJECT="${1:-mosquitto}"

KEEP_INCOMING="${KEEP_INCOMING:-3}"
KEEP_IMPORTS="${KEEP_IMPORTS:-3}"
KEEP_MONITORING_PER_BUILD="${KEEP_MONITORING_PER_BUILD:-12}"
KEEP_MONITORING_RUNS="${KEEP_MONITORING_RUNS:-12}"
KEEP_LEGACY_ETL_RUNS="${KEEP_LEGACY_ETL_RUNS:-3}"

case "${PROJECT}" in
  .*|*..*|*[!A-Za-z0-9._-]*)
    echo "PROJECT must be a simple path segment" >&2
    exit 2
    ;;
esac

for value_name in \
  KEEP_INCOMING \
  KEEP_IMPORTS \
  KEEP_MONITORING_PER_BUILD \
  KEEP_MONITORING_RUNS \
  KEEP_LEGACY_ETL_RUNS; do
  value="${!value_name}"
  case "${value}" in
    ''|*[!0-9]*)
      echo "${value_name} must be a non-negative integer" >&2
      exit 2
      ;;
  esac
done

INCOMING="${LAB}/incoming-vuln-bundles"
IMPORTS="${LAB}/imports"
MONITORING="${LAB}/monitoring/${PROJECT}"

cleanup_bundle_files() {
  local dir="$1"
  local keep="$2"
  local count
  local i
  local bundle
  local -a bundles=()

  [ -d "${dir}" ] || return 0
  mapfile -t bundles < <(
    find "${dir}" -maxdepth 1 -type f -name 'vuln-intel-bundle-*.tar.gz' -printf '%T@ %p\n' |
      sort -rn |
      awk '{print $2}'
  )

  count="${#bundles[@]}"
  for ((i=keep; i<count; i++)); do
    bundle="${bundles[$i]}"
    echo "Deleting old bundle set: ${bundle}"
    rm -f "${bundle}" "${bundle}.sha256" "${bundle}.ready"
  done
}

cleanup_import_dirs() {
  local dir="$1"
  local keep="$2"
  local count
  local i
  local -a imports=()

  [ -d "${dir}" ] || return 0
  mapfile -t imports < <(
    find "${dir}" -mindepth 1 -maxdepth 1 -type d -name 'vuln-intel-bundle-*' -printf '%T@ %p\n' |
      sort -rn |
      awk '{print $2}'
  )

  count="${#imports[@]}"
  for ((i=keep; i<count; i++)); do
    echo "Deleting old import directory: ${imports[$i]}"
    rm -rf "${imports[$i]}"
  done
}

cleanup_run_dirs() {
  local root="$1"
  local keep="$2"
  local count
  local i
  local -a runs=()

  [ -d "${root}" ] || return 0
  mapfile -t runs < <(
    find "${root}" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' |
      sort -rn |
      awk '{print $2}'
  )

  count="${#runs[@]}"
  for ((i=keep; i<count; i++)); do
    echo "Deleting old monitoring directory: ${runs[$i]}"
    rm -rf "${runs[$i]}"
  done
}

cleanup_legacy_build_results() {
  local root="$1"
  local keep="$2"
  local build_dir
  local build_id

  [ -d "${root}" ] || return 0
  for build_dir in "${root}"/*; do
    [ -d "${build_dir}" ] || continue
    build_id="$(basename "${build_dir}")"
    case "${build_id}" in
      runs|etl|''|*[!0-9]*) continue ;;
    esac
    cleanup_run_dirs "${build_dir}" "${keep}"
  done
}

echo "Applying monitoring retention for project ${PROJECT}"
cleanup_bundle_files "${INCOMING}" "${KEEP_INCOMING}"
cleanup_import_dirs "${IMPORTS}" "${KEEP_IMPORTS}"
cleanup_legacy_build_results "${MONITORING}" "${KEEP_MONITORING_PER_BUILD}"
cleanup_run_dirs "${MONITORING}/runs" "${KEEP_MONITORING_RUNS}"
cleanup_run_dirs "${MONITORING}/etl" "${KEEP_LEGACY_ETL_RUNS}"
echo "Monitoring retention cleanup completed"
