#!/usr/bin/env bash
set -euo pipefail

PROJECT="${TARGET_PROJECT:?TARGET_PROJECT is required}"
LAB_ROOT="${LAB:?LAB is required}"
OUTPUT_DIR="${MONITORING_RESULTS_DIR:-monitoring-results}"
SOURCE_DIR="${LAB_ROOT}/monitoring/${PROJECT}"
MAX_DEPTH="${MONITORING_RESULTS_MAX_DEPTH:-7}"
PRINT_LIMIT="${MONITORING_RESULTS_PRINT_LIMIT:-300}"

rm -rf "${OUTPUT_DIR}"
mkdir -p "${OUTPUT_DIR}"

if [ -d "${SOURCE_DIR}" ]; then
  cp -a "${SOURCE_DIR}/." "${OUTPUT_DIR}/"
else
  echo "No monitoring artifacts found at ${SOURCE_DIR}; archiving an empty result set."
fi

find "${OUTPUT_DIR}" -maxdepth "${MAX_DEPTH}" -type f | sort | sed -n "1,${PRINT_LIMIT}p" || true
