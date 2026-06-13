#!/usr/bin/env bash
set -euo pipefail

ROOT="${DEVSECOPS_FRONTIER_ROOT:-/opt/devsecops-frontier}"
CACHE="${ROOT}/cache"
WORK_ROOT="${ROOT}/work"
OUT="${ROOT}/out"
LOG_DIR="${ROOT}/logs"
BIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
GENERATED_AT="$(date -u +%Y%m%dT%H%M%SZ)"
BUNDLE_NAME="vuln-intel-bundle-${GENERATED_AT}"
WORK="${WORK_ROOT}/${BUNDLE_NAME}"
LOG="${LOG_DIR}/${BUNDLE_NAME}.log"
GPG_SIGNING_KEY="${GPG_SIGNING_KEY:-devsecops-bundle-signing@local}"
NVD_FEED_BASE_URL="${NVD_FEED_BASE_URL:-https://nvd.nist.gov/feeds/json/cve/2.0}"
NVD_FIRST_YEAR="${NVD_FIRST_YEAR:-2002}"
NVD_BUILDER="${NVD_CONTEXT_BUILDER:-${BIN_DIR}/build-nvd-context.py}"

test ! -e "${WORK}" || {
  echo "ERROR: work directory already exists: ${WORK}" >&2
  exit 1
}
mkdir -p "${CACHE}/grype" "${CACHE}/nvd" "${WORK}" "${OUT}" "${LOG_DIR}"
mkdir -p "${WORK}/nvd-input"
exec > >(tee -a "${LOG}") 2>&1

for command_name in awk cp curl find gpg grype gzip hostname ln mv python3 seq sha256sum sort tar tee xargs; do
  command -v "${command_name}" >/dev/null 2>&1 || {
    echo "ERROR: required command not found: ${command_name}" >&2
    exit 1
  }
done
test -s "${NVD_BUILDER}"
gpg --list-secret-keys "${GPG_SIGNING_KEY}" >/dev/null 2>&1 || {
  echo "ERROR: GPG signing key not found: ${GPG_SIGNING_KEY}" >&2
  exit 1
}
GPG_SIGNING_FINGERPRINT="$(
  gpg --batch --with-colons --fingerprint "${GPG_SIGNING_KEY}" \
    | awk -F: '$1 == "fpr" {print $10; exit}'
)"
test "${#GPG_SIGNING_FINGERPRINT}" -ge 40 || {
  echo "ERROR: could not resolve the GPG signing fingerprint" >&2
  exit 1
}

echo "=== Updating Grype database ==="
export GRYPE_DB_CACHE_DIR="${CACHE}/grype"
grype db update
grype db status -o json > "${WORK}/grype-db-status.json"
mkdir -p "${WORK}/grype"
cp -a "${CACHE}/grype/." "${WORK}/grype/"

echo "=== Downloading and verifying official NVD JSON 2.0 feeds ==="
CURRENT_YEAR="$(date -u +%Y)"
mkdir -p "${WORK}/nvd"
for year in $(seq "${NVD_FIRST_YEAR}" "${CURRENT_YEAR}"); do
  base_name="nvdcve-2.0-${year}"
  meta_path="${CACHE}/nvd/${base_name}.meta"
  feed_path="${CACHE}/nvd/${base_name}.json.gz"

  curl --fail --location --silent --show-error --retry 3 --retry-all-errors \
    --output "${meta_path}.tmp" \
    "${NVD_FEED_BASE_URL}/${base_name}.meta"
  mv "${meta_path}.tmp" "${meta_path}"

  curl --fail --location --silent --show-error --retry 3 --retry-all-errors \
    --output "${feed_path}.tmp" \
    "${NVD_FEED_BASE_URL}/${base_name}.json.gz"
  mv "${feed_path}.tmp" "${feed_path}"

  expected_sha256="$(
    awk -F: 'tolower($1) == "sha256" {value=$2; gsub(/[[:space:]]/, "", value); print tolower(value)}' \
      "${meta_path}"
  )"
  test "${#expected_sha256}" -eq 64 || {
    echo "ERROR: invalid SHA256 in ${meta_path}" >&2
    exit 1
  }
  actual_sha256="$(gzip -cd "${feed_path}" | sha256sum | awk '{print tolower($1)}')"
  if [ "${actual_sha256}" != "${expected_sha256}" ]; then
    echo "ERROR: NVD checksum mismatch for ${feed_path}" >&2
    exit 1
  fi

  ln "${meta_path}" "${WORK}/nvd-input/${base_name}.meta" 2>/dev/null \
    || cp "${meta_path}" "${WORK}/nvd-input/${base_name}.meta"
  ln "${feed_path}" "${WORK}/nvd-input/${base_name}.json.gz" 2>/dev/null \
    || cp "${feed_path}" "${WORK}/nvd-input/${base_name}.json.gz"
  echo "[OK] ${base_name}"
done

echo "=== Building NVD context index ==="
python3 "${NVD_BUILDER}" \
  --input "${WORK}/nvd-input" \
  --output "${WORK}/nvd/nvd-context.sqlite" \
  --report "${WORK}/nvd/build-report.json"
python3 - "${WORK}/nvd-input" "${WORK}/nvd/feed-inventory.json" <<'PY'
import json
import sys
from pathlib import Path

source = Path(sys.argv[1])
entries = []
for meta_path in sorted(source.glob("nvdcve-2.0-*.meta")):
    values = {}
    for line in meta_path.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition(":")
        if separator:
            values[key.strip()] = value.strip()
    entries.append({"feed": meta_path.stem, "metadata": values})
Path(sys.argv[2]).write_text(
    json.dumps({"source": "NVD JSON 2.0", "feeds": entries}, indent=2) + "\n",
    encoding="utf-8",
)
PY
rm -rf "${WORK}/nvd-input"
NVD_CONTEXT_SHA256="$(sha256sum "${WORK}/nvd/nvd-context.sqlite" | awk '{print $1}')"

echo "=== Writing bundle manifest ==="
cat > "${WORK}/manifest.json" <<EOF
{
  "bundle_name": "${BUNDLE_NAME}",
  "bundle_version": "${GENERATED_AT}",
  "generated_at_utc": "${GENERATED_AT}",
  "producer": "devsecops-frontier",
  "source_host_label": "$(hostname)",
  "format_version": "2.0",
  "signature": {
    "signing_key_fingerprint": "${GPG_SIGNING_FINGERPRINT}"
  },
  "contents": {
    "grype_db": true,
    "nvd_json_2_feed_provenance": true,
    "nvd_context_index": true
  },
  "nvd": {
    "source": "${NVD_FEED_BASE_URL}",
    "first_year": ${NVD_FIRST_YEAR},
    "last_year": ${CURRENT_YEAR},
    "context_index": "nvd/nvd-context.sqlite",
    "context_index_schema_version": "1",
    "context_index_sha256": "${NVD_CONTEXT_SHA256}",
    "feed_inventory": "nvd/feed-inventory.json"
  }
}
EOF

(
  cd "${WORK}"
  find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.asc -print0 \
    | sort -z \
    | xargs -0 sha256sum > SHA256SUMS
)
gpg --batch --yes \
  --local-user "${GPG_SIGNING_KEY}" \
  --detach-sign \
  --armor \
  "${WORK}/SHA256SUMS"

tar -C "${WORK_ROOT}" -czf "${OUT}/${BUNDLE_NAME}.tar.gz" "${BUNDLE_NAME}"
(
  cd "${OUT}"
  sha256sum "${BUNDLE_NAME}.tar.gz" > "${BUNDLE_NAME}.tar.gz.sha256"
)
cat > "${OUT}/${BUNDLE_NAME}.tar.gz.ready" <<EOF
bundle=${BUNDLE_NAME}.tar.gz
checksum=${BUNDLE_NAME}.tar.gz.sha256
generated_at_utc=${GENERATED_AT}
status=ready_for_manual_transfer
EOF

echo "Bundle: ${OUT}/${BUNDLE_NAME}.tar.gz"
echo "Checksum: ${OUT}/${BUNDLE_NAME}.tar.gz.sha256"
echo "Log: ${LOG}"
