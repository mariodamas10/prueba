#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SECRETS_DIR="${SCRIPT_DIR}/secrets"
POSTGRES_IMAGE="${POSTGRES_IMAGE:-postgres:16-alpine}"
BACKEND_CONTAINER_UID="${BACKEND_CONTAINER_UID:-10001}"

required_secrets=(
  postgres_owner_password.txt
  backend_db_password.txt
  ingestor_db_password.txt
  jenkins_api_token.txt
  jenkins_webhook_token.txt
  gitlab_access_token.txt
)

if ! command -v setfacl >/dev/null 2>&1; then
  echo "setfacl is required. Install the 'acl' package first." >&2
  exit 1
fi

for secret in "${required_secrets[@]}"; do
  path="${SECRETS_DIR}/${secret}"
  if [ ! -s "${path}" ]; then
    echo "Missing or empty secret: ${path}" >&2
    exit 1
  fi
  chmod 0600 "${path}"
done

POSTGRES_CONTAINER_UID="$(
  docker run --rm --entrypoint sh "${POSTGRES_IMAGE}" -c 'id -u postgres'
)"

postgres_secrets=(
  postgres_owner_password.txt
  backend_db_password.txt
  ingestor_db_password.txt
)
backend_secrets=(
  backend_db_password.txt
  jenkins_api_token.txt
  jenkins_webhook_token.txt
  gitlab_access_token.txt
)

for secret in "${postgres_secrets[@]}"; do
  setfacl -m "u:${POSTGRES_CONTAINER_UID}:r--" "${SECRETS_DIR}/${secret}"
done

for secret in "${backend_secrets[@]}"; do
  setfacl -m "u:${BACKEND_CONTAINER_UID}:r--" "${SECRETS_DIR}/${secret}"
done

echo "[OK] Secret ACLs configured"
echo "     PostgreSQL container UID: ${POSTGRES_CONTAINER_UID}"
echo "     Backend container UID:    ${BACKEND_CONTAINER_UID}"
echo
getfacl --absolute-names "${SECRETS_DIR}"/*.txt
