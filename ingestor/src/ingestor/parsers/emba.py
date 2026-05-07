from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..filesystem import read_text


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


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
    text = read_text(path)
    if not text:
        return None

    first_line = next((line for line in text.splitlines() if line.strip()), "")
    if ";" in first_line:
        return _parse_semicolon_kv_csv(path)
    return _parse_header_csv(path)


def _parse_header_csv(path: Path) -> Optional[FirmwareSummaryData]:
    try:
        with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            row = next(reader, None)
    except OSError:
        return None
    if not row:
        return None

    values = {
        _normalize_key(key): [value]
        for key, value in row.items()
        if key and value is not None and value.strip()
    }
    return _summary_from_values(values)


def _parse_semicolon_kv_csv(path: Path) -> Optional[FirmwareSummaryData]:
    values: dict[str, list[str]] = {}

    try:
        with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.reader(handle, delimiter=";")
            for row in reader:
                if not row:
                    continue

                key = _normalize_key(row[0])
                if not key:
                    continue

                cleaned_values = [
                    cell.strip()
                    for cell in row[1:]
                    if cell is not None and cell.strip() and cell.strip().upper() != "NA"
                ]
                values[key] = cleaned_values
    except OSError:
        return None

    if not values:
        return None
    return _summary_from_values(values)


def _parse_text(path: Path) -> Optional[FirmwareSummaryData]:
    text = read_text(path)
    if not text:
        return None
    text = ANSI_RE.sub("", text)
    values: dict[str, list[str]] = {}
    for line in text.splitlines():
        separator = ""
        if ":" in line:
            separator = ":"
            key, value = line.split(":", 1)
        elif "=" in line:
            separator = "="
            key, value = line.split("=", 1)
        elif ";" in line:
            separator = ";"
            key, value = line.split(";", 1)
        else:
            continue
        normalized_key = _normalize_key(key)
        raw_values = value.split(";") if separator == ";" else [value]
        cleaned_values = [
            cell.strip()
            for cell in raw_values
            if cell.strip() and cell.strip().upper() != "NA"
        ]
        if normalized_key and cleaned_values:
            values[normalized_key] = cleaned_values

    findings = _get_first_int_from_values(values, ["cve_counter", "cves", "cve_total"])
    if findings is None:
        match = re.search(r"Identified\s+(\d+)\s+CVE entries", text, re.IGNORECASE)
        if match:
            findings = int(match.group(1))

    modules = _get_first_int_from_values(
        values,
        ["modules_executed", "executed_modules", "modules"],
    )
    cve_binary_tool_used = _get_bool_from_values(
        values,
        ["cve_binary_tool_used", "cve_bin_tool_used", "cve_binary_tool"],
    )
    sbom_generated = _get_bool_from_values(values, ["sbom_generated", "cyclonedx_sbom_generated"])
    if sbom_generated is None and re.search(
        r"(Identified a SBOM|SBOM including \d+ software components)",
        text,
        re.IGNORECASE,
    ):
        sbom_generated = True

    return FirmwareSummaryData(
        findings_count=findings,
        modules_executed=modules,
        cve_binary_tool_used=cve_binary_tool_used,
        sbom_generated=sbom_generated,
    )


def _summary_from_values(values: dict[str, list[str]]) -> FirmwareSummaryData:
    findings = _get_first_int_from_values(values, ["cve_counter", "cves", "cve_total"])
    modules = _get_first_int_from_values(
        values,
        ["modules_executed", "executed_modules", "modules"],
    )
    cve_binary_tool_used = _get_bool_from_values(
        values,
        ["cve_binary_tool_used", "cve_bin_tool_used", "cve_binary_tool"],
    )
    sbom_generated = _get_bool_from_values(values, ["sbom_generated", "cyclonedx_sbom_generated"])

    return FirmwareSummaryData(
        findings_count=findings,
        modules_executed=modules,
        cve_binary_tool_used=cve_binary_tool_used,
        sbom_generated=sbom_generated,
    )


def _get_first_int_from_values(values: dict[str, list[str]], keys: list[str]) -> Optional[int]:
    for key in keys:
        entries = values.get(key)
        if not entries:
            continue
        for value in entries:
            match = re.search(r"\d+", value)
            if match:
                return int(match.group(0))
    return None


def _get_bool_from_values(values: dict[str, list[str]], keys: list[str]) -> Optional[bool]:
    for key in keys:
        entries = values.get(key)
        if not entries:
            continue
        for value in entries:
            lowered = value.strip().lower()
            if lowered in {"true", "yes", "1", "enabled", "used", "present", "generated"}:
                return True
            if lowered in {"false", "no", "0", "disabled", "unused", "absent", "not_generated"}:
                return False
    return None


def _normalize_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.strip().lower()).strip("_")
