#!/usr/bin/env bash
set -euo pipefail

BUNDLE="${1:?Usage: import-vuln-bundle.sh <vuln-intel-bundle.tar.gz>}"
CHECKSUM_FILE="${BUNDLE}.sha256"
LAB="${LAB:-/opt/devsecops-lab}"
IMPORTS="${LAB}/imports"
VULN_DBS="${LAB}/vuln-dbs"
EXPECTED_SIGNING_FINGERPRINT="${VULN_BUNDLE_SIGNING_FINGERPRINT:?VULN_BUNDLE_SIGNING_FINGERPRINT is required}"
TMP="$(mktemp -d)"

trap 'rm -rf "${TMP}" "${STAGING_IMPORT:-}"' EXIT

case "$(basename "${BUNDLE}")" in
  vuln-intel-bundle-*.tar.gz) ;;
  *)
    echo "ERROR: unexpected bundle filename: ${BUNDLE}" >&2
    exit 2
    ;;
esac

for command_name in awk basename chmod cp date dirname find flock gpg hostname ln mkdir mv python3 rm sha256sum sort tail tar; do
  command -v "${command_name}" >/dev/null 2>&1 || {
    echo "ERROR: required command not found: ${command_name}" >&2
    exit 1
  }
done
if [ -n "${DEVSECOPS_FILES_OWNER:-}" ]; then
  command -v chown >/dev/null 2>&1 || {
    echo "ERROR: chown is required when DEVSECOPS_FILES_OWNER is configured" >&2
    exit 1
  }
fi

test -s "${BUNDLE}" || {
  echo "ERROR: bundle does not exist or is empty: ${BUNDLE}" >&2
  exit 1
}
test -s "${CHECKSUM_FILE}" || {
  echo "ERROR: external checksum file is required: ${CHECKSUM_FILE}" >&2
  exit 1
}

(
  cd "$(dirname "${BUNDLE}")"
  checksum_name="$(basename "${CHECKSUM_FILE}")"
  bundle_name="$(basename "${BUNDLE}")"
  awk -v expected="${bundle_name}" '$2 == expected || $2 == "*" expected {found=1} END {exit !found}' \
    "${checksum_name}"
  sha256sum -c "${checksum_name}"
)

python3 - "${BUNDLE}" <<'PY'
import sys
import tarfile
from pathlib import PurePosixPath

with tarfile.open(sys.argv[1], "r:gz") as archive:
    for member in archive.getmembers():
        path = PurePosixPath(member.name)
        if path.is_absolute() or ".." in path.parts:
            raise SystemExit(f"ERROR: unsafe archive path: {member.name}")
        if member.issym() or member.islnk():
            target = PurePosixPath(member.linkname)
            if target.is_absolute() or ".." in target.parts:
                raise SystemExit(f"ERROR: unsafe archive link: {member.name}")
PY

mkdir -p "${IMPORTS}" "${VULN_DBS}"
exec 9>"${IMPORTS}/.vuln-bundle-import.lock"
flock -n 9 || {
  echo "ERROR: another vulnerability bundle import is already running" >&2
  exit 1
}

tar -xzf "${BUNDLE}" -C "${TMP}"
BUNDLE_DIR="$(find "${TMP}" -mindepth 1 -maxdepth 1 -type d -name 'vuln-intel-bundle-*' | sort | tail -1)"
test -n "${BUNDLE_DIR}" || {
  echo "ERROR: bundle root directory was not found" >&2
  exit 1
}

BUNDLE_NAME="$(basename "${BUNDLE_DIR}")"
IMPORT_DIR="${IMPORTS}/${BUNDLE_NAME}"
STAGING_IMPORT="${IMPORTS}/.${BUNDLE_NAME}.new.$$"

test -s "${BUNDLE_DIR}/manifest.json"
test -s "${BUNDLE_DIR}/SHA256SUMS"
test -s "${BUNDLE_DIR}/SHA256SUMS.asc"
test -s "${BUNDLE_DIR}/grype-db-status.json"
test -d "${BUNDLE_DIR}/grype"
test -s "${BUNDLE_DIR}/nvd/nvd-context.sqlite"
test -s "${BUNDLE_DIR}/nvd/build-report.json"
test -s "${BUNDLE_DIR}/nvd/feed-inventory.json"

SIGNATURE_STATUS="$(
  gpg --batch --status-fd 1 \
    --verify "${BUNDLE_DIR}/SHA256SUMS.asc" "${BUNDLE_DIR}/SHA256SUMS" 2>&1
)" || {
  printf '%s\n' "${SIGNATURE_STATUS}" >&2
  exit 1
}
printf '%s\n' "${SIGNATURE_STATUS}" \
  | awk -v expected="${EXPECTED_SIGNING_FINGERPRINT}" '
      $1 == "[GNUPG:]" && $2 == "VALIDSIG" &&
          (toupper($3) == toupper(expected) || toupper($12) == toupper(expected)) {
          valid = 1
      }
      END { exit !valid }
    ' || {
      echo "ERROR: bundle signature was not made by the configured signing key" >&2
      exit 1
    }
(
  cd "${BUNDLE_DIR}"
  sha256sum -c SHA256SUMS
)

python3 - "${BUNDLE_DIR}/manifest.json" "${BUNDLE_DIR}/nvd/nvd-context.sqlite" <<'PY'
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

manifest = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
index_path = Path(sys.argv[2])
if manifest.get("format_version") != "2.0":
    raise SystemExit("ERROR: unsupported vulnerability bundle format")
contents = manifest.get("contents", {})
if not (
    contents.get("grype_db") is True
    and contents.get("nvd_context_index") is True
    and contents.get("nvd_json_2_feed_provenance") is True
):
    raise SystemExit("ERROR: vulnerability bundle contents are incomplete")
expected = manifest.get("nvd", {}).get("context_index_sha256")
actual = hashlib.sha256(index_path.read_bytes()).hexdigest()
if expected != actual:
    raise SystemExit("ERROR: NVD context index hash does not match manifest")

connection = sqlite3.connect(f"file:{index_path.as_posix()}?mode=ro", uri=True)
try:
    integrity = connection.execute("PRAGMA integrity_check").fetchone()
    schema = connection.execute(
        "SELECT value FROM metadata WHERE key = 'schema_version'"
    ).fetchone()
finally:
    connection.close()
if not integrity or integrity[0] != "ok":
    raise SystemExit(f"ERROR: NVD context SQLite integrity check failed: {integrity}")
if not schema or schema[0] != "1":
    raise SystemExit(f"ERROR: unsupported NVD context schema: {schema}")
PY

BUNDLE_SHA256="$(sha256sum "${BUNDLE}" | awk '{print $1}')"
IMPORTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
IMPORT_HOST="$(hostname)"
IMPORT_METHOD="${VULN_BUNDLE_IMPORT_METHOD:-manual_transfer}"

if [ -d "${IMPORT_DIR}" ]; then
  EXISTING_SHA256="$(
    python3 - "${IMPORT_DIR}/import-record.json" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
data = json.loads(path.read_text(encoding="utf-8"))
print(data.get("sha256", ""))
PY
  )"
  if [ "${EXISTING_SHA256}" != "${BUNDLE_SHA256}" ]; then
    echo "ERROR: immutable bundle identity already exists with another checksum" >&2
    exit 1
  fi
  echo "Bundle already imported with the same checksum; reactivating it."
else
  mkdir -p "${STAGING_IMPORT}"
  cp -a "${BUNDLE_DIR}/." "${STAGING_IMPORT}/"

  python3 - \
    "${BUNDLE_DIR}/manifest.json" \
    "${STAGING_IMPORT}/current-bundle-manifest.json" \
    "${IMPORT_DIR}" \
    "${BUNDLE_SHA256}" \
    "${IMPORTED_AT}" \
    "${IMPORT_HOST}" \
    "${IMPORT_METHOD}" \
    "${BUNDLE}" <<'PY'
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

(
    manifest_raw,
    output_raw,
    import_dir_raw,
    bundle_sha256,
    imported_at,
    import_host,
    import_method,
    bundle_path,
) = sys.argv[1:]

data = json.loads(Path(manifest_raw).read_text(encoding="utf-8"))
generated_raw = data.get("generated_at_utc") or ""
generated_at = datetime.fromisoformat(generated_raw.replace("Z", "+00:00"))
if generated_at.tzinfo is None:
    generated_at = generated_at.replace(tzinfo=timezone.utc)
import_dir = Path(import_dir_raw)

data.update(
    {
        "imported_at_utc": imported_at,
        "valid_until": (
            generated_at + timedelta(days=30)
        ).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sha256": bundle_sha256,
        "signature_verified": True,
        "checksum_verified": True,
        "status": "active",
        "import_method": import_method,
        "import_host": import_host,
        "metadata_path": str(import_dir / "current-bundle-manifest.json"),
        "nvd_context_path": str(import_dir / "nvd" / "nvd-context.sqlite"),
        "notes": f"Imported from {bundle_path}",
    }
)
Path(output_raw).write_text(
    json.dumps(data, indent=2, ensure_ascii=False) + "\n",
    encoding="utf-8",
)
PY

  cp "${STAGING_IMPORT}/current-bundle-manifest.json" "${STAGING_IMPORT}/import-record.json"
  find "${STAGING_IMPORT}" -type d -exec chmod 755 {} \;
  find "${STAGING_IMPORT}" -type f -exec chmod 644 {} \;
  mv "${STAGING_IMPORT}" "${IMPORT_DIR}"
fi

rm -f "${VULN_DBS}/current.new.$$"
ln -s "${IMPORT_DIR}" "${VULN_DBS}/current.new.$$"
mv -Tf "${VULN_DBS}/current.new.$$" "${VULN_DBS}/current"

for link_name in grype nvd current-bundle-manifest.json current-grype-db-status.json; do
  case "${link_name}" in
    grype) target="current/grype" ;;
    nvd) target="current/nvd" ;;
    current-bundle-manifest.json) target="current/current-bundle-manifest.json" ;;
    current-grype-db-status.json) target="current/grype-db-status.json" ;;
  esac
  if [ -e "${VULN_DBS}/${link_name}" ] && [ ! -L "${VULN_DBS}/${link_name}" ]; then
    rm -rf "${VULN_DBS:?}/${link_name}"
  fi
  rm -f "${VULN_DBS}/${link_name}.new.$$"
  ln -s "${target}" "${VULN_DBS}/${link_name}.new.$$"
  mv -Tf "${VULN_DBS}/${link_name}.new.$$" "${VULN_DBS}/${link_name}"
done

if [ -n "${DEVSECOPS_FILES_OWNER:-}" ]; then
  chown -R "${DEVSECOPS_FILES_OWNER}" "${IMPORT_DIR}"
  chown -h "${DEVSECOPS_FILES_OWNER}" \
    "${VULN_DBS}/current" \
    "${VULN_DBS}/grype" \
    "${VULN_DBS}/nvd" \
    "${VULN_DBS}/current-bundle-manifest.json" \
    "${VULN_DBS}/current-grype-db-status.json"
fi

echo "Active immutable bundle: ${IMPORT_DIR}"
echo "Active Grype DB: ${VULN_DBS}/grype"
echo "Active NVD context: ${VULN_DBS}/nvd/nvd-context.sqlite"
