"""Construcción segura de evidencia persistible para artefactos."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

EVIDENCE_SCHEMA_VERSION = 1

_EXCLUDED_ARTIFACT_TYPES = {"binary", "corpus", "firmware_archive"}
_JSON_ARTIFACT_TYPES = {"json", "sarif"}
_TEXT_ARTIFACT_TYPES = {
    "sbom",
    "html_report",
    "log",
    "crash_report",
    "text_report",
    "emba_report",
}
_JSON_SUFFIXES = (".json", ".sarif")
_TEXT_SUFFIXES = (".csv", ".htm", ".html", ".log", ".md", ".txt", ".xml", ".yaml", ".yml")
_COMPRESSED_SUFFIXES = (
    ".7z",
    ".bz2",
    ".gz",
    ".rar",
    ".tar",
    ".tar.bz2",
    ".tar.gz",
    ".tar.xz",
    ".tgz",
    ".xz",
    ".zip",
    ".zst",
)
_GITLEAKS_SENSITIVE_KEYS = {"match", "secret"}
_REDACTED_VALUE = "[REDACTED]"
_MAGIC_HEADER_BYTES = 512


@dataclass(frozen=True)
class FileSignature:
    name: str
    media_type: str
    magic: bytes
    offset: int = 0


_BLOCKED_FILE_SIGNATURES = (
    FileSignature("ELF executable", "application/x-elf", b"\x7fELF"),
    FileSignature("DOS/PE executable", "application/vnd.microsoft.portable-executable", b"MZ"),
    FileSignature("Mach-O 32-bit executable", "application/x-mach-binary", b"\xfe\xed\xfa\xce"),
    FileSignature("Mach-O 64-bit executable", "application/x-mach-binary", b"\xfe\xed\xfa\xcf"),
    FileSignature("Mach-O 32-bit executable", "application/x-mach-binary", b"\xce\xfa\xed\xfe"),
    FileSignature("Mach-O 64-bit executable", "application/x-mach-binary", b"\xcf\xfa\xed\xfe"),
    FileSignature("ZIP archive", "application/zip", b"PK\x03\x04"),
    FileSignature("ZIP empty archive", "application/zip", b"PK\x05\x06"),
    FileSignature("ZIP spanned archive", "application/zip", b"PK\x07\x08"),
    FileSignature("GZIP archive", "application/gzip", b"\x1f\x8b"),
    FileSignature("BZIP2 archive", "application/x-bzip2", b"BZh"),
    FileSignature("XZ archive", "application/x-xz", b"\xfd7zXZ\x00"),
    FileSignature("7-Zip archive", "application/x-7z-compressed", b"7z\xbc\xaf'\x1c"),
    FileSignature("RAR archive v1.5+", "application/vnd.rar", b"Rar!\x1a\x07\x00"),
    FileSignature("RAR archive v5+", "application/vnd.rar", b"Rar!\x1a\x07\x01\x00"),
    FileSignature("Zstandard stream", "application/zstd", b"\x28\xb5\x2f\xfd"),
    FileSignature("POSIX tar archive", "application/x-tar", b"ustar", offset=257),
    FileSignature("PDF document", "application/pdf", b"%PDF-"),
    FileSignature("PNG image", "image/png", b"\x89PNG\r\n\x1a\n"),
    FileSignature("JPEG image", "image/jpeg", b"\xff\xd8\xff"),
    FileSignature("GIF image", "image/gif", b"GIF87a"),
    FileSignature("GIF image", "image/gif", b"GIF89a"),
    FileSignature("SQLite database", "application/vnd.sqlite3", b"SQLite format 3\x00"),
    FileSignature("Java class", "application/java-vm", b"\xca\xfe\xba\xbe"),
)


def build_artifact_evidence(
    path: Path,
    *,
    artifact_type: str,
    tool_name: str,
) -> dict[str, Any] | None:
    """Devuelve un sobre JSONB para JSON/texto y ``None`` para contenido pesado."""
    if not path.is_file():
        return None

    normalized_type = artifact_type.strip().lower()
    filename = path.name.lower()
    if normalized_type in _EXCLUDED_ARTIFACT_TYPES:
        return None

    try:
        with path.open("rb") as handle:
            header = handle.read(_MAGIC_HEADER_BYTES)
    except OSError as exc:
        logger.warning("Failed to inspect artifact signature %s: %s", path, exc)
        return None

    signature = detect_blocked_file_signature(header)
    if signature is not None:
        logger.warning(
            "Artifact evidence omitted because content signature identifies %s (%s): %s",
            signature.name,
            signature.media_type,
            path,
        )
        return None

    if filename.endswith(_COMPRESSED_SUFFIXES):
        return None

    try:
        raw = path.read_bytes()
    except OSError as exc:
        logger.warning("Failed to read artifact evidence %s: %s", path, exc)
        return None

    is_json = normalized_type in _JSON_ARTIFACT_TYPES or filename.endswith(_JSON_SUFFIXES)
    if is_json:
        return _json_evidence(
            raw,
            path=path,
            artifact_type=normalized_type,
            tool_name=tool_name,
        )

    is_text = normalized_type in _TEXT_ARTIFACT_TYPES or filename.endswith(_TEXT_SUFFIXES)
    if not is_text or b"\x00" in raw:
        return None

    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        logger.warning("Artifact is not valid UTF-8 text; evidence omitted: %s", path)
        return None

    return {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "format": "text",
        "media_type": _text_media_type(path, artifact_type=normalized_type),
        "charset": "utf-8",
        "content": content,
    }


def detect_blocked_file_signature(header: bytes) -> FileSignature | None:
    """Identifica formatos binarios o comprimidos no aptos para JSONB."""
    for signature in _BLOCKED_FILE_SIGNATURES:
        start = signature.offset
        end = start + len(signature.magic)
        if len(header) >= end and header[start:end] == signature.magic:
            return signature
    return None


def _json_evidence(
    raw: bytes,
    *,
    path: Path,
    artifact_type: str,
    tool_name: str,
) -> dict[str, Any] | None:
    try:
        text = raw.decode("utf-8-sig")
        content = json.loads(text, parse_constant=_reject_non_standard_number)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        logger.warning(
            "Artifact is not valid UTF-8 JSON; evidence omitted for %s: %s",
            path,
            exc,
        )
        return None

    redactions: list[str] = []
    if tool_name.strip().lower() == "gitleaks":
        content, redacted = _redact_json_keys(content, _GITLEAKS_SENSITIVE_KEYS)
        if redacted:
            redactions.append("gitleaks-secret-values")

    evidence: dict[str, Any] = {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "format": "json",
        "media_type": _json_media_type(path, artifact_type=artifact_type),
        "content": content,
    }
    if redactions:
        evidence["redactions"] = redactions
    return evidence


def _redact_json_keys(value: Any, sensitive_keys: set[str]) -> tuple[Any, bool]:
    if isinstance(value, dict):
        redacted = False
        result: dict[str, Any] = {}
        for key, child in value.items():
            if key.casefold() in sensitive_keys:
                result[key] = _REDACTED_VALUE
                redacted = True
                continue
            result[key], child_redacted = _redact_json_keys(child, sensitive_keys)
            redacted = redacted or child_redacted
        return result, redacted
    if isinstance(value, list):
        redacted = False
        result: list[Any] = []
        for child in value:
            sanitized, child_redacted = _redact_json_keys(child, sensitive_keys)
            result.append(sanitized)
            redacted = redacted or child_redacted
        return result, redacted
    return value, False


def _json_media_type(path: Path, *, artifact_type: str) -> str:
    filename = path.name.lower()
    if artifact_type == "sarif" or filename.endswith(".sarif"):
        return "application/sarif+json"
    if artifact_type == "sbom" or "cyclonedx" in filename or ".cdx." in filename:
        return "application/vnd.cyclonedx+json"
    return "application/json"


def _text_media_type(path: Path, *, artifact_type: str) -> str:
    suffix = path.suffix.lower()
    if artifact_type == "sbom" and suffix == ".xml":
        return "application/vnd.cyclonedx+xml"
    return {
        ".csv": "text/csv",
        ".htm": "text/html",
        ".html": "text/html",
        ".md": "text/markdown",
        ".xml": "application/xml",
        ".yaml": "application/yaml",
        ".yml": "application/yaml",
    }.get(suffix, "text/plain")


def _reject_non_standard_number(value: str) -> None:
    raise ValueError(f"non-standard JSON number: {value}")
