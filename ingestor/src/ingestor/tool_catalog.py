"""Catálogo de ejecuciones lógicas de herramientas.

Las claves de este módulo son contratos internos estables: conectan detección de
artefactos, parsers, tool runs persistidos y selección de evidencias.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class ToolSpec:
    """Descripción canónica de una herramienta o fase de herramienta."""

    run_key: str
    tool_name: str
    description: str


class RunKeys:
    """Identificadores estables de herramienta/fase dentro de una ejecución."""

    CODEQL = "codeql"
    COVERITY_SAST = "coverity/sast"
    COVERITY_CERT = "coverity/compliance/cert"
    COVERITY_MISRA = "coverity/compliance/misra"
    GITLEAKS = "gitleaks"
    GRYPE_SOURCE = "grype/source"
    GRYPE_MANUAL = "grype/manual"
    GRYPE_EMBA = "grype/emba"
    OWASPDC = "owaspdc"
    SYFT = "syft"
    MANUAL_MANIFEST = "manual-manifest"
    EMBA_SBOM = "emba/sbom"
    EMBA_VEX = "emba/vex"
    EMBA_F50 = "emba/f50"
    CHECKSEC = "checksec"
    LIBFUZZER = "libfuzzer"


TOOL_SPECS = {
    RunKeys.CODEQL: ToolSpec(RunKeys.CODEQL, "codeql", "CodeQL SAST SARIF"),
    RunKeys.COVERITY_SAST: ToolSpec(
        RunKeys.COVERITY_SAST,
        "coverity-standard",
        "Coverity standard SAST",
    ),
    RunKeys.COVERITY_CERT: ToolSpec(
        RunKeys.COVERITY_CERT,
        "coverity-cert",
        "Coverity CERT C compliance",
    ),
    RunKeys.COVERITY_MISRA: ToolSpec(
        RunKeys.COVERITY_MISRA,
        "coverity-misra",
        "Coverity MISRA C 2012 compliance",
    ),
    RunKeys.GITLEAKS: ToolSpec(RunKeys.GITLEAKS, "gitleaks", "Gitleaks secret scan"),
    RunKeys.GRYPE_SOURCE: ToolSpec(RunKeys.GRYPE_SOURCE, "grype", "Grype source SBOM scan"),
    RunKeys.GRYPE_MANUAL: ToolSpec(
        RunKeys.GRYPE_MANUAL,
        "grype",
        "Grype manual manifest scan",
    ),
    RunKeys.GRYPE_EMBA: ToolSpec(
        RunKeys.GRYPE_EMBA,
        "grype",
        "Grype offline EMBA SBOM scan",
    ),
    RunKeys.OWASPDC: ToolSpec(RunKeys.OWASPDC, "owaspdc", "OWASP Dependency-Check"),
    RunKeys.SYFT: ToolSpec(RunKeys.SYFT, "syft", "Syft source SBOM"),
    RunKeys.MANUAL_MANIFEST: ToolSpec(
        RunKeys.MANUAL_MANIFEST,
        "manual-manifest",
        "Manual component manifest",
    ),
    RunKeys.EMBA_SBOM: ToolSpec(RunKeys.EMBA_SBOM, "emba", "EMBA CycloneDX SBOM"),
    RunKeys.EMBA_VEX: ToolSpec(RunKeys.EMBA_VEX, "emba", "EMBA CycloneDX VEX"),
    RunKeys.EMBA_F50: ToolSpec(RunKeys.EMBA_F50, "emba", "EMBA f50 summary"),
    RunKeys.CHECKSEC: ToolSpec(RunKeys.CHECKSEC, "checksec", "Checksec hardening scan"),
    RunKeys.LIBFUZZER: ToolSpec(RunKeys.LIBFUZZER, "libfuzzer", "libFuzzer campaigns"),
}


def tool_name_for(run_key: str) -> Optional[str]:
    """Devuelve el nombre canónico de herramienta para una clave lógica."""
    spec = TOOL_SPECS.get(run_key)
    return spec.tool_name if spec else None
