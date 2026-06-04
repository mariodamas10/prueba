"""Funciones de hashing usadas para identidades y evidencias."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Optional


def sha256_file(path: Path) -> Optional[str]:
    """Calcula SHA-256 hexadecimal de un fichero completo.

    Args:
        path: Ruta del artefacto a hashear.

    Returns:
        Digest hexadecimal o `None` si el fichero no existe o no puede leerse.
    """
    if not path.exists() or not path.is_file():
        return None
    hasher = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                hasher.update(chunk)
    except OSError:
        return None
    return hasher.hexdigest()
