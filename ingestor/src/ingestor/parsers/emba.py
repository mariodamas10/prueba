from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..filesystem import read_text


@dataclass(frozen=True)
class FirmwareSummaryData:
    findings_count: Optional[int]
    modules_executed: Optional[int]
    cve_binary_tool_used: Optional[bool]
    sbom_generated: Optional[bool]


def parse_f50_aggregator(path: Path) -> Optional[FirmwareSummaryData]:
    if not path.exists():
        return None
    if path.suffix.lower() == ".csv":
        return _parse_csv(path)
    return _parse_text(path)


def _parse_csv(path: Path) -> Optional[FirmwareSummaryData]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            row = next(reader, None)
    except OSError:
        return None
    if not row:
        return None

    keys = {key.lower(): value for key, value in row.items() if key}
    findings = _get_int(keys, ["cve_counter", "cves", "cve_total"])
    modules = _get_int(keys, ["modules_executed", "modules"])
    cve_binary_tool_used = _get_bool(keys, ["cve_binary_tool_used"])
    sbom_generated = _get_bool(keys, ["sbom_generated"])

    return FirmwareSummaryData(
        findings_count=findings,
        modules_executed=modules,
        cve_binary_tool_used=cve_binary_tool_used,
        sbom_generated=sbom_generated,
    )


def _parse_text(path: Path) -> Optional[FirmwareSummaryData]:
    text = read_text(path)
    if not text:
        return None
    values: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
        elif "=" in line:
            key, value = line.split("=", 1)
        else:
            continue
        values[key.strip().lower()] = value.strip()

    findings = _get_int(values, ["cve_counter", "cves", "cve_total"])
    modules = _get_int(values, ["modules_executed", "modules"])
    cve_binary_tool_used = _get_bool(values, ["cve_binary_tool_used"])
    sbom_generated = _get_bool(values, ["sbom_generated"])

    return FirmwareSummaryData(
        findings_count=findings,
        modules_executed=modules,
        cve_binary_tool_used=cve_binary_tool_used,
        sbom_generated=sbom_generated,
    )


def _get_int(values: dict[str, str], keys: list[str]) -> Optional[int]:
    for key in keys:
        value = values.get(key)
        if value is None:
            continue
        stripped = value.strip()
        if stripped.isdigit():
            return int(stripped)
    return None


def _get_bool(values: dict[str, str], keys: list[str]) -> Optional[bool]:
    for key in keys:
        value = values.get(key)
        if value is None:
            continue
        lowered = value.strip().lower()
        if lowered in {"true", "yes", "1"}:
            return True
        if lowered in {"false", "no", "0"}:
            return False
    return None
