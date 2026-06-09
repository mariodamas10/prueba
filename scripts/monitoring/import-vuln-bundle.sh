#!/usr/bin/env bash
set -euo pipefail

BUNDLE="${1:?Usage: import-vuln-bundle.sh <vuln-intel-bundle.tar.gz>}"
LAB="${LAB:-/opt/devsecops-lab}"
IMPORTS="${LAB}/imports"
VULN_DBS="${LAB}/vuln-dbs"
TMP="$(mktemp -d)"

trap 'rm -rf "${TMP}"' EXIT

case "$(basename "${BUNDLE}")" in
  vuln-intel-bundle-*.tar.gz) ;;
  *)
    echo "ERROR: unexpected bundle filename: ${BUNDLE}" >&2
    exit 2
    ;;
esac

test -s "${BUNDLE}" || {
  echo "ERROR: bundle does not exist or is empty: ${BUNDLE}" >&2
  exit 1
}

for command_name in tar sha256sum python3 find grep awk flock; do
  command -v "${command_name}" >/dev/null 2>&1 || {
    echo "ERROR: required command not found: ${command_name}" >&2
    exit 1
  }
done

ARCHIVE_LIST="$(tar -tzf "${BUNDLE}")"
if grep -Eq '(^/|(^|/)\.\.(/|$))' <<<"${ARCHIVE_LIST}"; then
  echo "ERROR: bundle contains unsafe archive paths" >&2
  exit 1
fi

mkdir -p "${IMPORTS}" "${VULN_DBS}"
exec 9>"${LAB}/.vuln-bundle-import.lock"
flock -n 9 || {
  echo "ERROR: another vulnerability bundle import is already running" >&2
  exit 1
}

tar -xzf "${BUNDLE}" -C "${TMP}"

BUNDLE_DIR="$(find "${TMP}" -mindepth 1 -maxdepth 1 -type d -name 'vuln-intel-bundle-*' | sort | tail -1)"
test -n "${BUNDLE_DIR}" || {
  echo "ERROR: bundle root directory vuln-intel-bundle-* was not found" >&2
  exit 1
}

BUNDLE_NAME="$(basename "${BUNDLE_DIR}")"

test -s "${BUNDLE_DIR}/manifest.json"
test -s "${BUNDLE_DIR}/SHA256SUMS"
test -s "${BUNDLE_DIR}/grype-db-status.json"
test -d "${BUNDLE_DIR}/grype"

SIGNATURE_VERIFIED=false
if [ -f "${BUNDLE_DIR}/SHA256SUMS.asc" ]; then
  command -v gpg >/dev/null 2>&1 || {
    echo "ERROR: bundle is signed but gpg is not installed" >&2
    exit 1
  }
  gpg --verify "${BUNDLE_DIR}/SHA256SUMS.asc" "${BUNDLE_DIR}/SHA256SUMS"
  SIGNATURE_VERIFIED=true
fi

(
  cd "${BUNDLE_DIR}"
  sha256sum -c SHA256SUMS
)

IMPORT_DIR="${IMPORTS}/${BUNDLE_NAME}"
rm -rf "${IMPORT_DIR}"
mkdir -p "${IMPORT_DIR}"
cp -a "${BUNDLE_DIR}/." "${IMPORT_DIR}/"

BUNDLE_SHA256="$(sha256sum "${BUNDLE}" | awk '{print $1}')"
IMPORTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
IMPORT_HOST="$(hostname)"
IMPORT_METHOD="${VULN_BUNDLE_IMPORT_METHOD:-manual_transfer}"

python3 - \
  "${BUNDLE_DIR}/manifest.json" \
  "${IMPORT_DIR}/current-bundle-manifest.json" \
  "${BUNDLE_NAME}" \
  "${BUNDLE_SHA256}" \
  "${IMPORTED_AT}" \
  "${IMPORT_HOST}" \
  "${IMPORT_METHOD}" \
  "${SIGNATURE_VERIFIED}" \
  "${BUNDLE}" <<'PY'
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

(
    manifest_raw,
    output_raw,
    bundle_name,
    bundle_sha256,
    imported_at,
    import_host,
    import_method,
    signature_verified_raw,
    bundle_path,
) = sys.argv[1:]

data = json.loads(Path(manifest_raw).read_text(encoding="utf-8"))
generated_raw = (
    data.get("generated_at_utc")
    or data.get("generated_at")
    or data.get("created_at")
    or ""
)

generated_dt = None
if generated_raw:
    try:
        generated_dt = datetime.fromisoformat(str(generated_raw).replace("Z", "+00:00"))
        if generated_dt.tzinfo is None:
            generated_dt = generated_dt.replace(tzinfo=timezone.utc)
    except ValueError:
        generated_dt = None

valid_until = ""
if generated_dt:
    valid_until = (
        generated_dt + timedelta(hours=720)
    ).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

bundle_version = (
    data.get("bundle_version")
    or data.get("version")
    or (generated_dt.strftime("%Y%m%dT%H%M%SZ") if generated_dt else "")
    or bundle_name
)

data.update(
    {
        "bundle_name": data.get("bundle_name") or data.get("name") or bundle_name,
        "bundle_version": bundle_version,
        "generated_at_utc": (
            generated_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if generated_dt
            else generated_raw
        ),
        "imported_at_utc": imported_at,
        "valid_until": valid_until,
        "sha256": bundle_sha256,
        "signature_verified": signature_verified_raw.lower() == "true",
        "checksum_verified": True,
        "status": "active",
        "import_method": import_method,
        "import_host": import_host,
        "metadata_path": str(Path(output_raw)),
        "grype_db_status_path": str(Path(output_raw).parent / "grype-db-status.json"),
        "notes": f"Imported by import-vuln-bundle.sh from {bundle_path}",
    }
)

if not str(data.get("source_host_label") or "").strip():
    data["source_host_label"] = data.get("producer_host") or data.get("source_host") or import_host

Path(output_raw).write_text(
    json.dumps(data, indent=2, ensure_ascii=False) + "\n",
    encoding="utf-8",
)
PY

rm -rf "${VULN_DBS}/grype.new"
mkdir -p "${VULN_DBS}/grype.new"
cp -a "${BUNDLE_DIR}/grype/." "${VULN_DBS}/grype.new/"

rm -rf "${VULN_DBS}/grype.prev"
if [ -d "${VULN_DBS}/grype" ]; then
  mv "${VULN_DBS}/grype" "${VULN_DBS}/grype.prev"
fi

if ! mv "${VULN_DBS}/grype.new" "${VULN_DBS}/grype"; then
  [ ! -d "${VULN_DBS}/grype.prev" ] || mv "${VULN_DBS}/grype.prev" "${VULN_DBS}/grype"
  exit 1
fi

cp "${IMPORT_DIR}/current-bundle-manifest.json" "${VULN_DBS}/current-bundle-manifest.json"
cp "${BUNDLE_DIR}/grype-db-status.json" "${VULN_DBS}/current-grype-db-status.json"
cp "${IMPORT_DIR}/current-bundle-manifest.json" "${IMPORT_DIR}/import-record.json"

if [ -n "${DEVSECOPS_FILES_OWNER:-}" ]; then
  chown -R "${DEVSECOPS_FILES_OWNER}" \
    "${VULN_DBS}/grype" \
    "${IMPORT_DIR}" \
    "${VULN_DBS}/current-bundle-manifest.json" \
    "${VULN_DBS}/current-grype-db-status.json"
fi

find "${VULN_DBS}/grype" -type d -exec chmod 755 {} \;
find "${VULN_DBS}/grype" -type f -exec chmod 644 {} \;
chmod 644 "${VULN_DBS}/current-bundle-manifest.json" "${VULN_DBS}/current-grype-db-status.json"

echo "Active Grype DB: ${VULN_DBS}/grype"
echo "Active bundle manifest: ${VULN_DBS}/current-bundle-manifest.json"
echo "Import record: ${IMPORT_DIR}/import-record.json"
