from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from ..filesystem import read_json
from ..models import NormalizedSecretFinding

logger = logging.getLogger(__name__)


def parse_gitleaks(path: Path, tool_name: str = "gitleaks") -> list[NormalizedSecretFinding]:
    data = read_json(path)
    if data is None:
        return []

    items: list[dict[str, Any]] = []
    if isinstance(data, list):
        items = [item for item in data if isinstance(item, dict)]
    elif isinstance(data, dict):
        leaks = data.get("Leaks") or data.get("leaks") or []
        if isinstance(leaks, list):
            items = [item for item in leaks if isinstance(item, dict)]

    findings: list[NormalizedSecretFinding] = []
    for item in items:
        file_path = _first_value(item, ["File", "Path", "file", "path"])
        start_line = _first_int(item, ["StartLine", "Line", "line", "startLine"])
        if not file_path or start_line is None:
            continue
        detector = _first_value(item, ["Detector", "RuleID", "Rule", "ruleId"]) or "unknown"
        rule_id = _first_value(item, ["RuleID", "Rule", "ruleId"]) or detector
        description = _first_value(item, ["Description", "Title", "description"])
        end_line = _first_int(item, ["EndLine", "endLine"])

        findings.append(
            NormalizedSecretFinding(
                tool_name=tool_name,
                detector=detector,
                rule_id=rule_id,
                description=description,
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                redaction_state="redacted",
            )
        )

    return findings


def _first_value(item: dict[str, Any], keys: list[str]) -> str | None:
    for key in keys:
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if value is not None and not isinstance(value, (list, dict)):
            return str(value)
    return None


def _first_int(item: dict[str, Any], keys: list[str]) -> int | None:
    for key in keys:
        value = item.get(key)
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.strip().isdigit():
            return int(value.strip())
    return None
