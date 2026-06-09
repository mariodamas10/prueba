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
  python3 - <<'PY'
import ingestor
import psycopg
print(f"[OK] ingestor={ingestor.__file__}")
print("[OK] psycopg available")
PY
}

database_args() {
  printf '%s\n' \
    --db-host "${DEVSECOPS_DB_HOST:-postgres}" \
    --db-port "${DEVSECOPS_DB_PORT:-5432}" \
    --db-name "${DEVSECOPS_DB_NAME:-cipherbit}" \
    --db-user "${DEVSECOPS_DB_USER:-cipherbit_ingestor}" \
    --db-password-file "${DEVSECOPS_DB_PASSWORD_FILE:-/run/secrets/ingestor_db_password}"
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
    "${GIT_BRANCH:-}"; do
    branch="$(normalize_branch "${candidate}" 2>/dev/null || true)"
    [ -z "${branch}" ] || { printf '%s\n' "${branch}"; return 0; }
  done

  printf 'UNKNOWN\n'
}

run_ci_ingest() {
  load_project_config

  local project="${PROJECT_NAME:?PROJECT_NAME is required}"
  case "${project}" in
    .*|*..*|*[!A-Za-z0-9._-]*)
      echo "PROJECT_NAME must be a simple path segment" >&2
      return 2
      ;;
  esac
  local build_id="${BUILD_NUMBER:-manual}"
  case "${build_id}" in
    manual) ;;
    *[!0-9]*)
      echo "BUILD_NUMBER must be numeric" >&2
      return 2
      ;;
  esac
  local snapshot_dir="${LAB:?LAB is required}/artifacts/${project}/${build_id}"
  local results_dir="${snapshot_dir}/raw/results"
  local build_json="${snapshot_dir}/metadata/build.json"
  local source_root
  local notify_metadata
  local commit_sha
  local branch_safe
  local repo_url_safe

  verify_ingestor
  test -d "${results_dir}"
  test -s "${build_json}"

  source_root="$(pwd -P)"
  notify_metadata="${source_root}/results/metadata/ingest-metadata.json"
  commit_sha="$(json_field "${build_json}" git_commit)"
  branch_safe="$(resolve_branch "${build_json}")"
  repo_url_safe="$(json_field "${build_json}" repo_url)"

  [ -n "${commit_sha}" ] || commit_sha="${GIT_COMMIT:-UNKNOWN}"
  [ -n "${repo_url_safe}" ] || repo_url_safe="${PROJECT_REPO_URL:-}"

  mapfile -t db_args < <(database_args)
  python3 -m ingestor.cli \
    --results-dir "${results_dir}" \
    --source-root "${source_root}" \
    "${db_args[@]}" \
    --project-name "${PROJECT_DB_NAME:-${PROJECT_NAME}}" \
    --repo-url "${repo_url_safe}" \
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

    mapfile -t db_args < <(database_args)
    python3 -m ingestor.cli \
      --results-dir "${build_dir}/raw/results" \
      "${db_args[@]}" \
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
