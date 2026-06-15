#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-}"
OUTPUT="${2:-.env}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
TEMPLATE="${SCRIPT_DIR}/.env.example"

if [[ ! "${VERSION}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  echo "Usage: bash prepare-poc-env.sh <version> [output-file]" >&2
  echo "Example: bash prepare-poc-env.sh 0.1.0" >&2
  exit 2
fi

if [[ ! -f "${TEMPLATE}" ]]; then
  echo "Missing template: ${TEMPLATE}" >&2
  exit 1
fi

if [[ -e "${OUTPUT}" ]]; then
  echo "Refusing to overwrite existing file: ${OUTPUT}" >&2
  exit 1
fi

cp "${TEMPLATE}" "${OUTPUT}"
sed -i \
  -e "s|^FRONTEND_BIND_ADDRESS=.*|FRONTEND_BIND_ADDRESS=0.0.0.0|" \
  -e "s|^BACKEND_IMAGE=.*|BACKEND_IMAGE=cipherbit-appsec-backend:${VERSION}|" \
  -e "s|^FRONTEND_IMAGE=.*|FRONTEND_IMAGE=cipherbit-appsec-frontend:${VERSION}|" \
  -e "s|^INGESTOR_IMAGE=.*|INGESTOR_IMAGE=cipherbit-appsec-ingestor:${VERSION}|" \
  "${OUTPUT}"

echo "[OK] Created ${OUTPUT} for Cipherbit AppSec ${VERSION}"
echo "     Configure GitLab and Jenkins values before starting the stack."
grep -E '^(FRONTEND_BIND_ADDRESS|BACKEND_IMAGE|FRONTEND_IMAGE|INGESTOR_IMAGE)=' "${OUTPUT}"
