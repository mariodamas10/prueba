from __future__ import annotations

import hashlib
import re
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


def _normalize_path(value: str) -> str:
    return value.strip().strip("'\"").replace("\\", "/")


def _normalize_text(value: object) -> str:
    if value is None:
        return ""
    return _WHITESPACE.sub(" ", str(value).strip().lower())


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
