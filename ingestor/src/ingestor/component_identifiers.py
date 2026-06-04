from __future__ import annotations

"""Extracción de identificadores de componente en estructuras anidadas."""

from collections.abc import Iterator
from typing import Any, Optional


def first_purl(*values: Any) -> Optional[str]:
    """Devuelve el primer Package URL válido encontrado."""
    return _first_identifier("pkg:", *values)


def first_cpe(*values: Any) -> Optional[str]:
    """Devuelve el primer CPE válido encontrado."""
    return _first_identifier("cpe:", *values)


def _first_identifier(prefix: str, *values: Any) -> Optional[str]:
    for value in values:
        for candidate in _iter_strings(value):
            normalized = candidate.strip()
            if normalized.lower().startswith(prefix):
                return normalized
    return None


def _iter_strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
        return
    if isinstance(value, list):
        for entry in value:
            if isinstance(entry, str):
                yield entry
