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

load_project_config() {
  local project_config_path="${PROJECT_CONFIG:-.devsecops/project.env}"
  if [ -f "${project_config_path}" ]; then
    set -a
    # shellcheck disable=SC1090
    source "${project_config_path}"
    set +a
  fi
}

verify_ingestor() {
  test -d "${PLATFORM_DIR:?PLATFORM_DIR is required}"
  test -d "${INGESTOR_SRC:?INGESTOR_SRC is required}"
  test -f "${INGESTOR_SRC}/ingestor/cli.py"
  export PYTHONPATH="${INGESTOR_SRC}"
  python3 - <<'PY'
import ingestor
import psycopg2
print(f"[OK] ingestor={ingestor.__file__}")
print("[OK] psycopg2 available")
PY
}

json_field() {
  python3 - "$1" "$2" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
field = sys.argv[2]
if not path.is_file():
    print("")
else:
    try:
        print(json.loads(path.read_text(encoding="utf-8")).get(field, ""))
    except Exception:
        print("")
PY
}

normalize_branch() {
  local branch="${1:-}"
  branch="${branch#refs/heads/}"
  branch="${branch#refs/remotes/}"
  branch="${branch#remotes/}"
  branch="${branch#origin/}"
  if [ -z "${branch}" ] || [ "${branch}" = "HEAD" ]; then
    return 1
  fi
  printf '%s\n' "${branch}"
}

resolve_branch() {
  local build_json="$1"
  local branch=""
  local candidate=""

  for candidate in \
    "$(json_field "${build_json}" git_branch)" \
    "${PROJECT_BRANCH:-}" \
    "${CHANGE_BRANCH:-}" \
    "${BRANCH_NAME:-}" \
    "${GIT_BRANCH:-}" \
    "$(git symbolic-ref --short HEAD 2>/dev/null || true)" \
    "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)"; do
    branch="$(normalize_branch "${candidate}" 2>/dev/null || true)"
    [ -z "${branch}" ] || { printf '%s\n' "${branch}"; return 0; }
  done

  local commit="${GIT_COMMIT:-}"
  [ -n "${commit}" ] || commit="$(git rev-parse HEAD 2>/dev/null || true)"
  if [ -n "${commit}" ]; then
    while IFS= read -r candidate; do
      branch="$(normalize_branch "${candidate}" 2>/dev/null || true)"
      [ -z "${branch}" ] || { printf '%s\n' "${branch}"; return 0; }
    done <<EOF
$(git for-each-ref --format='%(refname:short)' --contains "${commit}" refs/remotes/origin 2>/dev/null || true)
EOF
  fi

  printf 'UNKNOWN\n'
}

run_ci_ingest() {
  load_project_config

  local project="${PROJECT_NAME:?PROJECT_NAME is required}"
  local build_id="${BUILD_NUMBER:-manual}"
  local snapshot_dir="${LAB:?LAB is required}/artifacts/${project}/${build_id}"
  local results_dir="${snapshot_dir}/raw/results"
  local build_json="${snapshot_dir}/metadata/build.json"

  verify_ingestor
  test -d "${results_dir}"
  test -s "${build_json}"

  local source_root
  source_root="$(pwd -P)"
  test -d "${source_root}"

  # El webhook de notificación (notify-devsecops.py) lee la metadata de ingesta
  # desde el workspace (`results/metadata/ingest-metadata.json`), no desde el
  # snapshot. Escribirla aquí garantiza que el `execution_id` llegue al backend
  # y se sincronicen las issues de GitLab del job principal.
  local notify_metadata="${source_root}/results/metadata/ingest-metadata.json"

  local commit_sha
  local branch_safe
  local repo_url_safe
  commit_sha="$(json_field "${build_json}" git_commit)"
  branch_safe="$(resolve_branch "${build_json}")"
  repo_url_safe="$(json_field "${build_json}" repo_url)"

  [ -n "${commit_sha}" ] || commit_sha="$(git rev-parse HEAD 2>/dev/null || echo "${GIT_COMMIT:-UNKNOWN}")"
  [ -n "${repo_url_safe}" ] || repo_url_safe="$(git config --get remote.origin.url 2>/dev/null || echo "${PROJECT_REPO_URL:-}")"

  python3 -m ingestor.cli \
    --results-dir "${results_dir}" \
    --source-root "${source_root}" \
    --dsn "${DEVSECOPS_DB_DSN:?DEVSECOPS_DB_DSN is required}" \
    --project-name "${PROJECT_DB_NAME:-${PROJECT_NAME}}" \
    --repo-url "${repo_url_safe:-${PROJECT_REPO_URL:-}}" \
    --branch "${branch_safe}" \
    --commit-sha "${commit_sha}" \
    --pipeline-id "${JOB_NAME:-devsecops-ci}" \
    --build-number "${build_id}" \
    --execution-type "${EXECUTION_TYPE:-ci_pipeline}" \
    --trigger-type "${TRIGGER_TYPE:-jenkins}" \
    --metadata-output "${notify_metadata}"
}

run_monitoring_ingest() {
  local run_id="${BUILD_NUMBER:-manual}"
  local run_root="${LAB:?LAB is required}/monitoring/${TARGET_PROJECT:?TARGET_PROJECT is required}/runs/${run_id}"
  local etl_root="${run_root}/etl"

  verify_ingestor
  test -d "${run_root}"
  test -d "${etl_root}"

  for build_dir in "${etl_root}"/*; do
    [ -d "${build_dir}/raw/results" ] || continue

    local original_build
    local build_json
    local commit_sha
    local branch_safe
    local repo_url_safe
    local source_build_number
    original_build="$(basename "${build_dir}")"
    build_json="${build_dir}/metadata/build.json"

    commit_sha="$(json_field "${build_json}" git_commit)"
    branch_safe="$(resolve_branch "${build_json}")"
    repo_url_safe="$(json_field "${build_json}" repo_url)"
    source_build_number="$(json_field "${build_json}" jenkins_build_number)"

    [ -n "${commit_sha}" ] || commit_sha="UNKNOWN"
    [ -n "${repo_url_safe}" ] || repo_url_safe="${PROJECT_REPO_URL:-}"
    [ -n "${source_build_number}" ] || source_build_number="${original_build}"

    python3 -m ingestor.cli \
      --results-dir "${build_dir}/raw/results" \
      --dsn "${DEVSECOPS_DB_DSN:?DEVSECOPS_DB_DSN is required}" \
      --project-name "${PROJECT_DB_NAME:?PROJECT_DB_NAME is required}" \
      --repo-url "${repo_url_safe}" \
      --branch "${branch_safe}" \
      --commit-sha "${commit_sha}" \
      --pipeline-id "${JOB_NAME:-devsecops-monitoring}" \
      --build-number "${run_id}" \
      --source-build-number "${source_build_number}" \
      --execution-type offline_reanalysis \
      --trigger-type "${TRIGGER_TYPE:-scheduled}" \
      --metadata-output "${build_dir}/metadata/ingest-metadata.json"
  done
}

case "${MODE}" in
  ci)
    run_ci_ingest
    ;;
  monitoring)
    run_monitoring_ingest
    ;;
  *)
    echo "Unsupported ingest mode: ${MODE}" >&2
    exit 2
    ;;
esac
