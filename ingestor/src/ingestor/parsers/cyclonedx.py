from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from ..filesystem import read_json
from ..models import RawComponent


def parse_cyclonedx_components(
    path: Path, source_type: str, tool_name: str
) -> list[RawComponent]:
    data = read_json(path)
    if not isinstance(data, dict):
        return []

    components = []
    for index, comp in enumerate(data.get("components", []) or []):
        if not isinstance(comp, dict):
            continue
        bom_ref = comp.get("bom-ref") or comp.get("bomRef")
        component_role = _normalize_role(
            _get_cdx_property_value(
                comp,
                [
                    "devsecops:component-role",
                    "devsecops:component_role",
                    "component-role",
                    "component_role",
                ],
            )
        )
        included_in_build = _parse_bool(
            _get_cdx_property_value(
                comp,
                [
                    "devsecops:included-in-product-build",
                    "devsecops:included_in_product_build",
                    "included-in-product-build",
                    "included_in_product_build",
                ],
            )
        )
        included_in_runtime = _parse_bool(
            _get_cdx_property_value(
                comp,
                [
                    "devsecops:included-in-runtime-artifact",
                    "devsecops:included_in_runtime_artifact",
                    "included-in-runtime-artifact",
                    "included_in_runtime_artifact",
                ],
            )
        )
        confidence = _parse_float(
            _get_cdx_property_value(
                comp,
                [
                    "devsecops:confidence",
                    "confidence",
                ],
            )
        )
        raw_id = f"{tool_name}:{index}"
        components.append(
            RawComponent(
                raw_id=raw_id,
                name=comp.get("name"),
                version=comp.get("version"),
                purl=comp.get("purl"),
                cpe=_first_cpe(comp.get("cpe")),
                bom_ref=bom_ref,
                source_type=source_type,
                tool_name=tool_name,
                artifact_path=str(path),
                evidence_path=f"$.components[{index}]",
                component_role=component_role,
                included_in_product_build=included_in_build,
                included_in_runtime_artifact=included_in_runtime,
                confidence=confidence if confidence is not None else 0.8,
            )
        )
    return components


def _first_cpe(value: Any):
    if isinstance(value, list):
        for entry in value:
            if isinstance(entry, str) and entry.strip():
                return entry.strip()
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _get_cdx_property_value(component: dict[str, Any], names: list[str]) -> Optional[str]:
    properties = component.get("properties") or []
    if not isinstance(properties, list):
        return None
    name_set = {name.lower() for name in names}
    for prop in properties:
        if not isinstance(prop, dict):
            continue
        prop_name = str(prop.get("name") or "").strip().lower()
        if prop_name in name_set:
            value = prop.get("value")
            if value is None:
                return None
            return str(value).strip()
    return None


def _normalize_role(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    normalized = value.strip().lower()
    for separator in ("-", " ", "."):
        normalized = normalized.replace(separator, "_")
    if normalized in {"product_dependency", "runtime_dependency", "dev_dependency", "build_tool"}:
        return normalized
    if normalized in {"optional_dependency", "optional"}:
        return "optional_dependency"
    if normalized in {"sca_validation_fixture", "test_fixture", "fixture"}:
        return "sca_validation_fixture"
    if normalized in {"bundled_dependency", "vendored_dependency", "vendor_dependency"}:
        return "product_dependency"
    return "unknown"


def _parse_bool(value: Optional[str]) -> Optional[bool]:
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered in {"true", "yes", "1"}:
        return True
    if lowered in {"false", "no", "0"}:
        return False
    return None


def _parse_float(value: Optional[str]) -> Optional[float]:
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        return None
