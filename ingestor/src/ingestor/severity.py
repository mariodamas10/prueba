from __future__ import annotations

"""Normalización de severidades entre herramientas heterogéneas."""

from typing import Any


def map_severity(value: Any) -> str:
    """Convierte severidades textuales o puntuaciones CVSS a valores canónicos."""
    if value is None:
        return "unknown"

    if isinstance(value, (int, float)):
        return _map_numeric(float(value))

    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return "unknown"
        try:
            return _map_numeric(float(stripped))
        except ValueError:
            pass
        normalized = stripped.lower()
        if normalized in {"critical", "blocker"}:
            return "critical"
        if normalized in {"high", "severe"}:
            return "high"
        if normalized in {"medium", "moderate", "med"}:
            return "medium"
        if normalized in {"low", "minor"}:
            return "low"
        if normalized in {"info", "informational"}:
            return "info"
        if normalized in {"negligible", "none"}:
            return "negligible"
        if normalized in {"warning", "warn"}:
            return "medium"
        if normalized in {"error"}:
            return "high"
        if normalized in {"note"}:
            return "low"
        if normalized in {"unknown", "unspecified"}:
            return "unknown"

    return "unknown"


def _map_numeric(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"
