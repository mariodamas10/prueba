from __future__ import annotations

from pathlib import Path
from typing import Any

from ..filesystem import read_json
from ..models import NormalizedHardeningResult


def parse_checksec(path: Path, tool_name: str = "checksec") -> list[NormalizedHardeningResult]:
    data = read_json(path)
    entries = _extract_entries(data)
    results: list[NormalizedHardeningResult] = []

    for entry in entries:
        binary_path = _first_value(entry, ["file", "binary", "path"])
        if not binary_path:
            continue
        relro = _normalize_relro(entry.get("relro") or entry.get("RELRO"))
        nx = _parse_bool(entry.get("nx") or entry.get("NX"))
        pie = _parse_bool(entry.get("pie") or entry.get("PIE"))
        canary = _parse_bool(entry.get("canary") or entry.get("Canary"))
        fortify = _parse_bool(entry.get("fortify_source") or entry.get("FORTIFY_SOURCE"))
        stripped = _parse_bool(entry.get("stripped") or entry.get("Stripped"))
        if stripped is False and ("symbols" in entry or "Symbols" in entry):
            symbols = _parse_bool(entry.get("symbols") or entry.get("Symbols"))
            stripped = not symbols if symbols is not None else stripped

        passed = nx and pie and canary and relro == "full" and fortify

        results.append(
            NormalizedHardeningResult(
                tool_name=tool_name,
                binary_path=binary_path,
                arch=_first_value(entry, ["arch", "architecture"]) or "unknown",
                nx=nx,
                pie=pie,
                relro=relro,
                canary=canary,
                fortify_source=fortify,
                stripped=stripped,
                passed=passed,
                artifact_path=binary_path,
            )
        )

    return results


def _extract_entries(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [entry for entry in data if isinstance(entry, dict)]
    if not isinstance(data, dict):
        return []
    if data and all(isinstance(value, dict) for value in data.values()):
        entries = []
        for key, value in data.items():
            if not isinstance(value, dict):
                continue
            entry = {"file": key}
            entry.update(value)
            entries.append(entry)
        if entries:
            return entries
    for key in ["files", "results", "analysis", "binaries"]:
        value = data.get(key)
        if isinstance(value, list):
            return [entry for entry in value if isinstance(entry, dict)]
        if isinstance(value, dict):
            return [value]
    return []


def _normalize_relro(value: Any) -> str:
    if not value:
        return "none"
    text = str(value).lower()
    if "full" in text:
        return "full"
    if "partial" in text:
        return "partial"
    if "none" in text:
        return "none"
    return text


def _parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    text = str(value).strip().lower()
    if text in {"yes", "true", "enabled", "y", "pie", "pie-enabled"}:
        return True
    if text in {"no", "false", "disabled", "n"}:
        return False
    if text in {"full"}:
        return True
    return False


def _first_value(entry: dict[str, Any], keys: list[str]) -> str | None:
    for key in keys:
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None
