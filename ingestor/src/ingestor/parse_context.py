"""Contexto mutable de parsing para una ejecución de ingesta.

Este módulo evita que el orquestador tenga que pasar múltiples listas y mapas
entre parsers. Centraliza la creación de tool runs lógicos, el registro de
artefactos y la lectura opcional de metadatos exportados por el pipeline.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .bundle_metadata import parse_datetime
from .filesystem import read_json
from .models import (
    ArtifactSpec,
    NormalizedComplianceFinding,
    NormalizedFuzzingCrash,
    NormalizedFuzzingResult,
    NormalizedFirmwareSummary,
    NormalizedHardeningResult,
    NormalizedScaFinding,
    NormalizedSecretFinding,
    NormalizedSastFinding,
    NormalizedVulnerability,
    RawComponent,
    ToolRunPlan,
)
from .tool_catalog import tool_name_for

logger = logging.getLogger(__name__)


@dataclass
class ParsedResultsBuilder:
    """Acumulador de resultados detectados antes de construir `ParsedResults`."""

    results_dir: Path
    execution_type: str
    tool_runs: dict[str, ToolRunPlan]
    tool_run_metadata: dict[str, dict]
    artifacts: list[ArtifactSpec]
    sast_findings: list[NormalizedSastFinding]
    compliance_findings: list[NormalizedComplianceFinding]
    secret_findings: list[NormalizedSecretFinding]
    raw_components: list[RawComponent]
    vulnerabilities: list[NormalizedVulnerability]
    sca_findings: list[NormalizedScaFinding]
    fuzzing_results: list[NormalizedFuzzingResult]
    fuzzing_crashes: list[NormalizedFuzzingCrash]
    hardening_results: list[NormalizedHardeningResult]
    firmware_summary: Optional[NormalizedFirmwareSummary] = None

    def ensure_tool(self, run_key: str, tool_name: str | None = None) -> None:
        """Garantiza que exista un `ToolRunPlan` para la clave indicada.

        Args:
            run_key: Clave lógica estable de la herramienta y fase.
            tool_name: Nombre explícito si no puede derivarse del catálogo.

        Notes:
            Si existe metadata de pipeline, prevalece sobre los valores por
            defecto para conservar tiempos, exit codes y versión de herramienta.
        """
        if run_key not in self.tool_runs:
            now = datetime.now(timezone.utc)
            metadata = self.tool_run_metadata.get(run_key, {})
            metadata_tool_name = _metadata_str(metadata, "tool_name")
            started_at = _metadata_datetime(metadata, "started_at") or now
            finished_at = _metadata_datetime(metadata, "finished_at") or started_at
            self.tool_runs[run_key] = ToolRunPlan(
                run_key=run_key,
                tool_name=metadata_tool_name or tool_name or tool_name_for(run_key) or run_key,
                tool_version=_metadata_str(metadata, "tool_version") or "unknown",
                status=_metadata_status(metadata, "status"),
                started_at=started_at,
                finished_at=finished_at,
                exit_code=_metadata_int(metadata, "exit_code"),
                config_hash=_metadata_str(metadata, "config_hash"),
                command_summary=_metadata_str(metadata, "command_summary"),
            )

    def add_artifact(self, run_key: str, artifact_type: str, path: Path) -> None:
        """Registra un artefacto y su asociación con un tool run lógico."""
        self.ensure_tool(run_key)
        logical_name = _logical_name(self.results_dir, path)
        self.artifacts.append(
            ArtifactSpec(
                run_key=run_key,
                tool_name=self.tool_runs[run_key].tool_name,
                artifact_type=artifact_type,
                logical_name=logical_name,
                path=str(path),
            )
        )

    def append_command_summary_detail(self, run_key: str, detail: str | None) -> None:
        """Añade información no sensible al resumen del comando ejecutado."""
        if not detail:
            return
        self.ensure_tool(run_key)
        plan = self.tool_runs[run_key]
        current = (plan.command_summary or plan.tool_name).strip()
        if detail.lower() in current.lower():
            return
        self.tool_runs[run_key] = replace(plan, command_summary=f"{current}; {detail}")


def load_tool_run_metadata(results_dir: Path) -> dict[str, dict]:
    """Carga metadatos opcionales de ejecuciones de herramienta.

    Args:
        results_dir: Directorio de resultados desde el que se buscan ficheros
            `tool-runs.json` o `tool_runs.json`.

    Returns:
        Mapa por `run_key` con los metadatos encontrados.

    Notes:
        El fichero es opcional para mantener compatibilidad con pipelines
        antiguos que no exportaban metadatos estructurados.
    """
    metadata_path = _find_metadata_file(results_dir, "tool-runs.json")
    if metadata_path is None:
        metadata_path = _find_metadata_file(results_dir, "tool_runs.json")
    if metadata_path is None:
        return {}

    data = read_json(metadata_path)
    if isinstance(data, dict):
        raw_entries = data.get("tool_runs") or data.get("toolRuns") or data.get("runs") or []
    elif isinstance(data, list):
        raw_entries = data
    else:
        return {}

    metadata: dict[str, dict] = {}
    for entry in raw_entries:
        if not isinstance(entry, dict):
            continue
        run_key = _first_metadata_value(entry, ["run_key", "runKey", "id"])
        if not run_key:
            continue
        metadata[str(run_key)] = entry

    if metadata:
        logger.info("Loaded tool run metadata from %s", metadata_path)
    return metadata


def _find_metadata_file(results_dir: Path, filename: str) -> Optional[Path]:
    candidates = [
        results_dir / "metadata" / filename,
        results_dir.parent / "metadata" / filename,
        results_dir.parent.parent / "metadata" / filename,
    ]
    return next((path for path in candidates if path.exists()), None)


def _metadata_str(metadata: dict, key: str) -> Optional[str]:
    value = _first_metadata_value(metadata, [key, _camel_case(key)])
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _metadata_int(metadata: dict, key: str) -> Optional[int]:
    value = _first_metadata_value(metadata, [key, _camel_case(key)])
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        logger.warning("Invalid integer in tool run metadata: %s=%r", key, value)
        return None


def _metadata_datetime(metadata: dict, key: str) -> Optional[datetime]:
    value = _first_metadata_value(metadata, [key, _camel_case(key)])
    if value is None:
        return None
    return parse_datetime(str(value))


def _metadata_status(metadata: dict, key: str) -> str:
    status = (_metadata_str(metadata, key) or "success").lower()
    aliases = {
        "failure": "failed",
        "cancelled": "canceled",
        "aborted": "canceled",
    }
    status = aliases.get(status, status)
    if status in {"queued", "running", "success", "failed", "unstable", "skipped", "canceled", "timeout"}:
        return status
    logger.warning("Invalid tool run status in metadata: %s", status)
    return "success"


def _first_metadata_value(metadata: dict, keys: list[str]):
    for key in keys:
        value = metadata.get(key)
        if value is not None:
            return value
    return None


def _camel_case(value: str) -> str:
    parts = value.split("_")
    return parts[0] + "".join(part.capitalize() for part in parts[1:])


def _logical_name(root: Path, path: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return path.name
