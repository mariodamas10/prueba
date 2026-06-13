from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .filesystem import file_info, read_json

logger = logging.getLogger(__name__)

LEGACY_BUNDLE_MANIFEST_PATHS = [
    Path("/opt/devsecops-lab/vuln-dbs/current-bundle-manifest.json"),
    Path("/opt/devsecops-lab/imports/current-bundle-manifest.json"),
]


@dataclass(frozen=True)
class VulnerabilityBundleSpec:
    bundle_name: str
    bundle_version: str
    generated_at: datetime
    imported_at: Optional[datetime]
    valid_until: Optional[datetime]
    sha256: str
    signature_verified: bool
    status: str
    source_host_label: str
    import_method: Optional[str]
    metadata_path: Optional[str]
    nvd_context_path: Optional[str]
    nvd_context_sha256: Optional[str]
    notes: Optional[str]


def resolve_vulnerability_bundle(results_dir: Path) -> Optional[VulnerabilityBundleSpec]:
    local_manifest = _best_bundle_from_manifests(
        _bundle_manifest_candidates(results_dir),
        require_contents=True,
    )
    if local_manifest:
        path, spec = local_manifest
        logger.info("Loaded vulnerability bundle metadata from %s", path)
        return spec

    grype_status_path = results_dir / "sca" / "grype-db-status.json"
    spec = _bundle_from_grype_status(grype_status_path)
    if spec:
        return spec

    legacy_manifest = _best_bundle_from_manifests(
        LEGACY_BUNDLE_MANIFEST_PATHS,
        require_contents=False,
    )
    if legacy_manifest:
        path, spec = legacy_manifest
        logger.info("Loaded vulnerability bundle metadata from %s", path)
        return spec

    logger.info("No vulnerability bundle metadata found")
    return None


def parse_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def _best_bundle_from_manifests(
    candidates: list[Path],
    require_contents: bool,
) -> Optional[tuple[Path, VulnerabilityBundleSpec]]:
    best: Optional[tuple[int, int, Path, VulnerabilityBundleSpec]] = None
    for index, path in enumerate(candidates):
        spec = _bundle_from_manifest(path, require_contents=require_contents)
        if not spec:
            continue
        score = _bundle_metadata_score(spec)
        if best is None or score > best[0]:
            best = (score, index, path, spec)
    if best is None:
        return None
    return best[2], best[3]


def _bundle_metadata_score(spec: VulnerabilityBundleSpec) -> int:
    score = 0
    if spec.imported_at is not None:
        score += 8
    if spec.valid_until is not None:
        score += 4
    if spec.import_method:
        score += 2
    if spec.notes:
        score += 1
    if spec.signature_verified:
        score += 1
    if spec.status == "active":
        score += 1
    return score


def _bundle_manifest_candidates(results_dir: Path) -> list[Path]:
    relative_candidates = [
        Path("current-bundle-manifest.json"),
        Path("metadata") / "current-bundle-manifest.json",
        Path("sca") / "current-bundle-manifest.json",
        Path("sca") / "vulnerability-bundle.json",
        Path("metadata") / "vulnerability-bundle.json",
    ]
    metadata_candidates = [
        Path("metadata") / "current-bundle-manifest.json",
        Path("metadata") / "vulnerability-bundle.json",
    ]

    candidates: list[Path] = []
    seen: set[Path] = set()

    def add(candidate: Path) -> None:
        resolved = candidate.resolve() if candidate.exists() else candidate
        if resolved in seen:
            return
        seen.add(resolved)
        candidates.append(candidate)

    for relative in relative_candidates:
        add(results_dir / relative)

    for base in results_dir.parents:
        for relative in metadata_candidates:
            add(base / relative)

    return candidates


def _bundle_from_manifest(path: Path, require_contents: bool = True) -> Optional[VulnerabilityBundleSpec]:
    if not path.exists():
        return None
    data = read_json(path)
    if not isinstance(data, dict):
        return None
    payload = data.get("bundle") if isinstance(data.get("bundle"), dict) else data
    if require_contents and "contents" not in payload and "contents" not in data:
        logger.warning("Ignoring bundle manifest without contents: %s", path)
        return None

    bundle_name = _first_manifest_value(payload, ["bundle_name", "bundleName", "name"])
    generated_at = parse_datetime(
        _first_manifest_value(
            payload,
            [
                "generated_at",
                "generatedAt",
                "generated_at_utc",
                "generatedAtUtc",
                "created_at",
                "createdAt",
            ],
        )
    )
    bundle_version = _first_manifest_value(
        payload,
        ["bundle_version", "bundleVersion", "version"],
    )
    if not bundle_version and generated_at:
        bundle_version = generated_at.strftime("%Y%m%dT%H%M%SZ")
    if not bundle_version:
        bundle_version = _first_manifest_value(payload, ["generated_at_utc", "generatedAtUtc"])
    if generated_at is None and bundle_version:
        generated_at = _parse_bundle_version_datetime(bundle_version)
    if generated_at is None:
        generated_at = _file_mtime_datetime(path)
    sha256 = _first_manifest_value(payload, ["sha256", "checksum", "sha"]) or file_info(path)[0] or ""
    source_host_label = _first_manifest_value(
        payload, ["source_host_label", "sourceHostLabel", "source", "host"]
    ) or "monitoring-snapshot"
    if not (bundle_name and bundle_version and generated_at and sha256 and source_host_label):
        logger.warning("Ignoring incomplete bundle manifest: %s", path)
        return None

    imported_at = parse_datetime(
        _first_manifest_value(payload, ["imported_at", "importedAt", "imported_at_utc", "importedAtUtc"])
    )
    valid_until = parse_datetime(
        _first_manifest_value(payload, ["valid_until", "validUntil", "expires_at", "expiresAt"])
    )
    signature_verified = _parse_bool(
        _first_manifest_value(payload, ["signature_verified", "signatureVerified"])
    )
    status = _first_manifest_value(payload, ["status"]) or "imported"
    import_method = _first_manifest_value(payload, ["import_method", "importMethod"])
    metadata_path = _first_manifest_value(payload, ["metadata_path", "metadataPath", "path"]) or str(
        path
    )
    nvd_context_path = _first_manifest_value(
        payload,
        ["nvd_context_path", "nvdContextPath"],
    )
    nvd_payload = payload.get("nvd") if isinstance(payload.get("nvd"), dict) else {}
    nvd_context_sha256 = _first_manifest_value(
        nvd_payload,
        ["context_index_sha256", "contextIndexSha256"],
    )
    notes = _first_manifest_value(payload, ["notes", "note"])

    return VulnerabilityBundleSpec(
        bundle_name=bundle_name,
        bundle_version=bundle_version,
        generated_at=generated_at,
        imported_at=imported_at,
        valid_until=valid_until,
        sha256=sha256,
        signature_verified=signature_verified,
        status=status,
        source_host_label=source_host_label,
        import_method=import_method,
        metadata_path=metadata_path,
        nvd_context_path=nvd_context_path,
        nvd_context_sha256=nvd_context_sha256,
        notes=notes,
    )


def _parse_bundle_version_datetime(value: str) -> Optional[datetime]:
    parsed = parse_datetime(value)
    if parsed:
        return parsed
    text = value.strip()
    for fmt in ("%Y%m%dT%H%M%SZ", "%Y%m%d%H%M%S", "%Y%m%d"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _file_mtime_datetime(path: Path) -> Optional[datetime]:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    except OSError:
        return None


def _bundle_from_grype_status(path: Path) -> Optional[VulnerabilityBundleSpec]:
    if not path.exists():
        return None
    data = read_json(path)
    if not isinstance(data, dict):
        return None

    sha256 = data.get("checksum") or data.get("sha256")
    generated_at = parse_datetime(data.get("built") or data.get("updated"))
    if not sha256 or not generated_at:
        return None

    bundle_version = str(data.get("schemaVersion") or data.get("dbVersion") or "unknown")
    source_host_label = str(data.get("location") or data.get("source") or "unknown")

    return VulnerabilityBundleSpec(
        bundle_name="grype-db",
        bundle_version=bundle_version,
        generated_at=generated_at,
        imported_at=None,
        valid_until=None,
        sha256=str(sha256),
        signature_verified=False,
        status="imported",
        source_host_label=source_host_label,
        import_method="grype-db-status",
        metadata_path=str(path),
        nvd_context_path=None,
        nvd_context_sha256=None,
        notes=None,
    )


def _first_manifest_value(payload: dict, keys: list[str]) -> Optional[str]:
    for key in keys:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if value is not None and not isinstance(value, (list, dict)):
            return str(value)
    return None


def _parse_bool(value: Optional[str]) -> bool:
    if value is None:
        return False
    return str(value).strip().lower() in {"true", "yes", "1"}
