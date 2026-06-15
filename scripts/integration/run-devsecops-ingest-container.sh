#!/usr/bin/env bash
set -euo pipefail

MODE="ci"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --mode)
      MODE="${2:?--mode requires a value}"
      shift 2
      ;;
    --mode=*)
      MODE="${1#--mode=}"
      shift
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

case "${MODE}" in
  ci|monitoring) ;;
  *)
    echo "Unsupported ingest mode: ${MODE}" >&2
    exit 2
    ;;
esac

: "${LAB:?LAB is required}"
: "${DEVSECOPS_DB_PASSWORD_FILE:?DEVSECOPS_DB_PASSWORD_FILE is required}"

INGESTOR_IMAGE="${INGESTOR_IMAGE:-cipherbit-appsec-ingestor:local}"
DEVSECOPS_DOCKER_NETWORK="${DEVSECOPS_DOCKER_NETWORK:-cipherbit_ingestion}"
WORKSPACE_PATH="$(pwd -P)"
LAB_PATH="$(cd "${LAB}" && pwd -P)"
PASSWORD_PATH="$(readlink -f "${DEVSECOPS_DB_PASSWORD_FILE}")"
MOUNT_ARGS=(
  --mount "type=bind,src=${WORKSPACE_PATH},dst=/workspace,readonly"
)

test -r "${PASSWORD_PATH}"
docker image inspect "${INGESTOR_IMAGE}" >/dev/null
docker network inspect "${DEVSECOPS_DOCKER_NETWORK}" >/dev/null

case "${MODE}" in
  ci)
    ARTIFACTS_PATH="${LAB_PATH}/artifacts"
    METADATA_PATH="${WORKSPACE_PATH}/results/metadata"
    test -d "${ARTIFACTS_PATH}"
    mkdir -p "${METADATA_PATH}"
    MOUNT_ARGS+=(
      --mount "type=bind,src=${ARTIFACTS_PATH},dst=/opt/devsecops-lab/artifacts,readonly"
      --mount "type=bind,src=${METADATA_PATH},dst=/workspace/results/metadata"
    )
    ;;
  monitoring)
    : "${TARGET_PROJECT:?TARGET_PROJECT is required for monitoring ingestion}"
    : "${BUILD_NUMBER:?BUILD_NUMBER is required for monitoring ingestion}"
    case "${TARGET_PROJECT}" in
      .*|*..*|*[!A-Za-z0-9._-]*)
        echo "TARGET_PROJECT must be a simple path segment" >&2
        exit 2
        ;;
    esac
    case "${BUILD_NUMBER}" in
      *[!0-9]*)
        echo "BUILD_NUMBER must be numeric" >&2
        exit 2
        ;;
    esac
    RUN_PATH="${LAB_PATH}/monitoring/${TARGET_PROJECT}/runs/${BUILD_NUMBER}"
    test -d "${RUN_PATH}"
    MOUNT_ARGS+=(
      --mount "type=bind,src=${RUN_PATH},dst=/opt/devsecops-lab/monitoring/${TARGET_PROJECT}/runs/${BUILD_NUMBER}"
    )
    ;;
esac

docker run --rm \
  --network "${DEVSECOPS_DOCKER_NETWORK}" \
  --user "$(id -u):$(id -g)" \
  --read-only \
  --tmpfs /tmp:size=128m,mode=1777 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 100 \
  --workdir /workspace \
  "${MOUNT_ARGS[@]}" \
  --mount "type=bind,src=${PASSWORD_PATH},dst=/run/secrets/ingestor_db_password,readonly" \
  --env LAB=/opt/devsecops-lab \
  --env RESULTS="${RESULTS:-results}" \
  --env PROJECT_CONFIG="${PROJECT_CONFIG:-.devsecops/project.env}" \
  --env PROJECT_NAME="${PROJECT_NAME:-}" \
  --env PROJECT_DB_NAME="${PROJECT_DB_NAME:-}" \
  --env PROJECT_REPO_URL="${PROJECT_REPO_URL:-}" \
  --env PROJECT_BRANCH="${PROJECT_BRANCH:-}" \
  --env TARGET_PROJECT="${TARGET_PROJECT:-}" \
  --env BUILD_NUMBER="${BUILD_NUMBER:-}" \
  --env JOB_NAME="${JOB_NAME:-}" \
  --env GIT_COMMIT="${GIT_COMMIT:-}" \
  --env GIT_BRANCH="${GIT_BRANCH:-}" \
  --env BRANCH_NAME="${BRANCH_NAME:-}" \
  --env CHANGE_BRANCH="${CHANGE_BRANCH:-}" \
  --env EXECUTION_TYPE="${EXECUTION_TYPE:-ci_pipeline}" \
  --env TRIGGER_TYPE="${TRIGGER_TYPE:-jenkins}" \
  --env DEVSECOPS_DB_HOST="${DEVSECOPS_DB_HOST:-postgres}" \
  --env DEVSECOPS_DB_PORT="${DEVSECOPS_DB_PORT:-5432}" \
  --env DEVSECOPS_DB_NAME="${DEVSECOPS_DB_NAME:-cipherbit}" \
  --env DEVSECOPS_DB_USER="${DEVSECOPS_DB_USER:-cipherbit_ingestor}" \
  --env DEVSECOPS_DB_PASSWORD_FILE=/run/secrets/ingestor_db_password \
  --entrypoint /bin/bash \
  "${INGESTOR_IMAGE}" \
  /app/bin/run-devsecops-ingest.sh --mode "${MODE}"
