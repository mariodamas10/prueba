from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Optional

from .hashing import sha256_file

logger = logging.getLogger(__name__)


def read_json(path: Path) -> Optional[Any]:
    if not path.exists():
        logger.warning("Missing file: %s", path)
        return None
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Failed to read JSON %s: %s", path, exc)
        return None


def read_text(path: Path) -> Optional[str]:
    if not path.exists():
        logger.warning("Missing file: %s", path)
        return None
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("Failed to read text %s: %s", path, exc)
        return None


def file_info(path: Path) -> tuple[Optional[str], Optional[int]]:
    if not path.exists() or not path.is_file():
        return None, None
    sha256 = sha256_file(path)
    try:
        size_bytes = path.stat().st_size
    except OSError:
        size_bytes = None
    return sha256, size_bytes


def resolve_path(base_dir: Path, raw_path: str) -> Path:
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return candidate
    return (base_dir / candidate).resolve()
