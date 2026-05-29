from __future__ import annotations

import hashlib
import re
from dataclasses import replace
from pathlib import Path
from typing import Iterable, Optional

from .models import NormalizedSastLocation

_WHITESPACE = re.compile(r"\s+")


def native_fingerprint(tool_name: str, source: str, value: object) -> tuple[str, str] | None:
    normalized = _normalize_text(value)
    if not normalized:
        return None
    algorithm = f"sast-native-v1:{tool_name}:{source}"
    return _sha256("|".join([algorithm, normalized])), algorithm


def fallback_fingerprint(
    *,
    tool_name: str,
    rule_id: str,
    message: str,
    cwe_ids: Optional[str],
    locations: Iterable[NormalizedSastLocation],
) -> tuple[str, str]:
    primary = next(iter(locations), None)
    parts = [
        "sast-fallback-v1",
        tool_name,
        rule_id,
        _normalize_path(primary.file_path if primary else ""),
        _normalize_text(primary.function_name if primary else None),
        _normalize_text(message),
        _normalize_text(cwe_ids),
    ]
    return _sha256("|".join(parts)), "sast-fallback-v1"


def add_source_snippets(
    locations: list[NormalizedSastLocation],
    source_root: Path | None,
    context_lines: int = 8,
) -> list[NormalizedSastLocation]:
    if source_root is None:
        return locations

    enriched: list[NormalizedSastLocation] = []
    for location in locations:
        snippet = _read_snippet(source_root, location.file_path, location.start_line, context_lines)
        if snippet is None:
            enriched.append(location)
            continue
        snippet_text, start_line, end_line = snippet
        enriched.append(
            replace(
                location,
                snippet=snippet_text,
                snippet_start_line=start_line,
                snippet_end_line=end_line,
            )
        )
    return enriched


def _read_snippet(
    source_root: Path,
    file_path: str,
    target_line: int,
    context_lines: int,
) -> tuple[str, int, int] | None:
    source_file = _resolve_source_file(source_root, file_path)
    if source_file is None or not source_file.is_file():
        return None

    lines = source_file.read_text(encoding="utf-8", errors="replace").splitlines()
    if target_line < 1 or target_line > len(lines):
        return None

    start_line = max(1, target_line - context_lines)
    end_line = min(len(lines), target_line + context_lines)
    snippet = "\n".join(lines[start_line - 1 : end_line])
    return snippet, start_line, end_line


def _resolve_source_file(source_root: Path, file_path: str) -> Path | None:
    source_root = source_root.resolve()
    raw = file_path.strip().strip("'\"")
    if not raw:
        return None

    relative = _relative_source_path(raw)
    if relative is None:
        return None

    candidate = (source_root / relative).resolve()
    return candidate if _is_relative_to(candidate, source_root) else None


def _relative_source_path(value: str) -> Path | None:
    normalized = _normalize_path(value)
    if not normalized:
        return None

    # Scanner output is data, not authority. Reject absolute paths so a crafted
    # report cannot make the ingestor persist snippets from outside source_root.
    if Path(normalized).is_absolute() or re.match(r"^[A-Za-z]:/", normalized):
        return None

    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return None
    return Path(*parts)


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _normalize_path(value: str) -> str:
    return value.strip().strip("'\"").replace("\\", "/")


def _normalize_text(value: object) -> str:
    if value is None:
        return ""
    return _WHITESPACE.sub(" ", str(value).strip().lower())


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
