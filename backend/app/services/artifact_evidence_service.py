"""Catálogo de evidencias principales descargables desde el dashboard."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal

from app.db.models import Artifact


EvidenceTechnique = Literal["sca", "sast", "sbom", "hardening", "cve-monitor"]


@dataclass(frozen=True)
class EvidenceRule:
    technique: EvidenceTechnique
    logical_name: str
    label: str
    order: int


EVIDENCE_RULES = (
    EvidenceRule("sca", "sca/grype-manual-manifest.json", "Grype - manifiesto manual", 10),
    EvidenceRule("sca", "sca/grype-source.json", "Grype - código fuente", 20),
    EvidenceRule("sca", "emba/sbom/emba_cyclonedx_vex_sbom.json", "EMBA - VEX CycloneDX", 30),
    EvidenceRule("sast", "sast/codeql.sarif", "CodeQL - informe SARIF", 10),
    EvidenceRule("sast", "sast/coverity-standard.json", "Coverity - análisis estándar", 20),
    EvidenceRule("sbom", "sca/sbom-source.cyclonedx.json", "Syft - SBOM CycloneDX", 10),
    EvidenceRule("sbom", "emba/sbom/emba_cyclonedx_sbom.json", "EMBA - SBOM CycloneDX", 20),
    EvidenceRule("hardening", "hardening/checksec.json", "checksec - endurecimiento", 10),
    EvidenceRule("cve-monitor", "sca/grype-emba.json", "Grype - reevaluación EMBA", 10),
)


def downloadable_evidence(
    artifacts: list[Artifact],
    technique: EvidenceTechnique,
) -> list[tuple[Artifact, EvidenceRule]]:
    """Selecciona la evidencia imprescindible para una técnica."""
    matches: list[tuple[Artifact, EvidenceRule]] = []
    for artifact in artifacts:
        rule = evidence_rule(artifact.logical_name, technique)
        if rule is not None:
            matches.append((artifact, rule))
    return sorted(
        matches,
        key=lambda item: (item[1].order, item[0].created_at, item[0].id),
    )


def evidence_rule(logical_name: str, technique: EvidenceTechnique) -> EvidenceRule | None:
    normalized_name = logical_name.replace("\\", "/").strip("/").casefold()
    for rule in EVIDENCE_RULES:
        is_expected_path = (
            normalized_name == rule.logical_name
            or normalized_name.endswith(f"/{rule.logical_name}")
        )
        if rule.technique == technique and is_expected_path:
            return rule
    return None


def evidence_filename(artifact: Artifact) -> str:
    """Obtiene un nombre de descarga seguro sin exponer rutas internas."""
    filename = PurePosixPath(artifact.logical_name.replace("\\", "/")).name
    sanitized = "".join(
        character
        for character in filename
        if character.isalnum() or character in "._-"
    )
    return sanitized or f"evidence-{artifact.id}.json"


def serialize_evidence(evidence: dict) -> tuple[bytes, str]:
    """Serializa el sobre persistido sin devolver metadatos internos."""
    content_format = evidence.get("format")
    content = evidence.get("content")
    media_type = evidence.get("media_type") or "application/octet-stream"
    if content_format == "json":
        body = (json.dumps(content, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        return body, media_type
    if content_format == "text" and isinstance(content, str):
        return content.encode("utf-8"), media_type
    raise ValueError("unsupported artifact evidence envelope")
