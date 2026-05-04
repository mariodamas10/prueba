from __future__ import annotations

from pathlib import Path
from typing import Any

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
                evidence_path=f"components[{index}]",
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
