from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from ..filesystem import read_json
from ..models import NormalizedSastFinding, NormalizedSastLocation
from ..sast_evidence import add_source_snippets, fallback_fingerprint, native_fingerprint
from ..severity import map_severity

logger = logging.getLogger(__name__)

_CWE_PATTERN = re.compile(r"\bCWE[-_/]?(\d+)\b", re.IGNORECASE)


def parse_sarif_codeql(
    path: Path,
    tool_name: str = "codeql",
    source_root: Path | None = None,
) -> list[NormalizedSastFinding]:
    data = read_json(path)
    if not isinstance(data, dict):
        return []

    findings: list[NormalizedSastFinding] = []
    runs = data.get("runs", [])
    for run in runs:
        if not isinstance(run, dict):
            continue
        rule_map = _build_rule_map(run)
        for result in run.get("results", []) or []:
            if not isinstance(result, dict):
                continue
            raw_rule = result.get("rule")
            result_rule = raw_rule if isinstance(raw_rule, dict) else {}
            rule_id = str(result.get("ruleId") or result_rule.get("id") or "unknown")
            rule = rule_map.get(rule_id, {})
            rule_name = _rule_name(rule, rule_id)
            message = _text_from(result.get("message")) or ""

            raw_result_props = result.get("properties")
            result_props: dict[str, Any] = (
                raw_result_props if isinstance(raw_result_props, dict) else {}
            )
            raw_rule_props = rule.get("properties")
            rule_props: dict[str, Any] = raw_rule_props if isinstance(raw_rule_props, dict) else {}

            security_raw = result_props.get("security-severity") or rule_props.get("security-severity")
            security_severity = _to_float(security_raw)
            raw_default_config = rule.get("defaultConfiguration")
            default_config = raw_default_config if isinstance(raw_default_config, dict) else {}
            level = result.get("level") or default_config.get("level")
            severity = map_severity(security_severity if security_severity is not None else level)

            precision = result_props.get("precision") or rule_props.get("precision")
            cwe_ids = _extract_cwe_ids(rule_props.get("tags"))

            locations: list[NormalizedSastLocation] = []
            for loc in result.get("locations", []) or []:
                parsed = _parse_location(loc)
                if parsed:
                    locations.append(parsed)
            locations = add_source_snippets(locations, source_root)
            fingerprint, fingerprint_algorithm = _fingerprint_for_result(
                result=result,
                rule_id=rule_id,
                tool_name=tool_name,
                message=message,
                cwe_ids=cwe_ids,
                locations=locations,
            )

            findings.append(
                NormalizedSastFinding(
                    tool_name=tool_name,
                    rule_id=rule_id,
                    rule_name=rule_name,
                    message=message,
                    severity=severity,
                    security_severity=security_severity,
                    precision=precision,
                    category=None,
                    cwe_ids=cwe_ids,
                    fingerprint=fingerprint,
                    fingerprint_algorithm=fingerprint_algorithm,
                    locations=locations,
                )
            )
    return findings


def _build_rule_map(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rules = run.get("tool", {}).get("driver", {}).get("rules", [])
    rule_map = {}
    if isinstance(rules, list):
        for rule in rules:
            rule_id = rule.get("id")
            if rule_id:
                rule_map[rule_id] = rule
    return rule_map


def _rule_name(rule: dict[str, Any], fallback: str) -> str:
    return (
        rule.get("name")
        or _text_from(rule.get("shortDescription"))
        or _text_from(rule.get("fullDescription"))
        or fallback
    )


def _text_from(value: Any) -> str | None:
    if isinstance(value, dict):
        return value.get("text") or value.get("markdown")
    if isinstance(value, str):
        return value
    return None


def _extract_cwe_ids(tags: Any) -> str | None:
    if not tags:
        return None
    if isinstance(tags, str):
        tags = [tags]
    cwes: list[str] = []
    if isinstance(tags, list):
        for tag in tags:
            if not isinstance(tag, str):
                continue
            cwes.extend(f"CWE-{match.group(1)}" for match in _CWE_PATTERN.finditer(tag))
    return ",".join(sorted(set(cwes))) if cwes else None


def _parse_location(location: dict[str, Any]) -> NormalizedSastLocation | None:
    physical = location.get("physicalLocation", {})
    artifact = physical.get("artifactLocation", {})
    region = physical.get("region", {})

    file_path = artifact.get("uri") or artifact.get("uriBaseId")
    if not file_path:
        return None

    start_line = region.get("startLine")
    if start_line is None:
        return None

    logical_locations = location.get("logicalLocations") or []
    function_name = None
    if isinstance(logical_locations, list) and logical_locations:
        function_name = logical_locations[0].get("name")

    return NormalizedSastLocation(
        file_path=file_path,
        start_line=start_line,
        end_line=region.get("endLine"),
        start_column=region.get("startColumn"),
        end_column=region.get("endColumn"),
        function_name=function_name,
        message=_text_from(location.get("message")),
    )


def _fingerprint_for_result(
    *,
    result: dict[str, Any],
    rule_id: str,
    tool_name: str,
    message: str,
    cwe_ids: str | None,
    locations: list[NormalizedSastLocation],
) -> tuple[str, str]:
    primary_path = locations[0].file_path if locations else ""
    native = _first_native_fingerprint(result)
    if native:
        key, value = native
        calculated = native_fingerprint(tool_name, key, f"{rule_id}|{primary_path}|{value}")
        if calculated:
            return calculated
    return fallback_fingerprint(
        tool_name=tool_name,
        rule_id=rule_id,
        message=message,
        cwe_ids=cwe_ids,
        locations=locations,
    )


def _first_native_fingerprint(result: dict[str, Any]) -> tuple[str, str] | None:
    raw_fingerprints = result.get("fingerprints")
    if isinstance(raw_fingerprints, dict):
        for key in sorted(raw_fingerprints):
            value = raw_fingerprints.get(key)
            if value:
                return f"fingerprints.{key}", str(value)

    raw_partial = result.get("partialFingerprints")
    if isinstance(raw_partial, dict):
        preferred = ["primaryLocationLineHash", "primaryLocationStartColumnFingerprint"]
        for key in preferred:
            value = raw_partial.get(key)
            if value:
                return f"partialFingerprints.{key}", str(value)
        for key in sorted(raw_partial):
            value = raw_partial.get(key)
            if value:
                return f"partialFingerprints.{key}", str(value)
    return None


def _to_float(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None
