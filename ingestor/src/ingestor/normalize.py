"""Normalización y deduplicación de componentes de producto.

El módulo fusiona evidencias procedentes de SBOM, EMBA, manifiestos manuales y
otras herramientas para construir un inventario único por ejecución. La salida
mantiene tanto el componente consolidado como la relación hacia cada evidencia
bruta para preservar auditabilidad.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from .models import ComponentEvidence, NormalizedComponent, NormalizedComponentSet, RawComponent

CONFIDENCE_BY_SOURCE_COUNT = {
    1: 0.6,
    2: 0.9,
}

FILE_LIKE_SUFFIXES = {
    ".cmake",
    ".cfg",
    ".ini",
    ".json",
    ".md",
    ".py",
    ".rst",
    ".toml",
    ".txt",
    ".yaml",
    ".yml",
}


def normalize_components(raw_components: list[RawComponent]) -> NormalizedComponentSet:
    """Fusiona componentes brutos en identidades normalizadas.

    Args:
        raw_components: Componentes detectados por parsers de SBOM, SCA,
            firmware o manifiestos manuales.

    Returns:
        Conjunto con componentes deduplicados y mapa de identificador bruto a
        clave normalizada.

    Notes:
        La función descarta entradas que parecen ficheros de configuración o
        metadatos, porque esas rutas suelen aparecer en SBOMs como artefactos
        auxiliares y no como dependencias de producto.
    """
    raw_components = [raw for raw in raw_components if not _should_filter_component(raw)]
    grouped: dict[str, list[RawComponent]] = {}
    raw_to_key: dict[str, str] = {}

    for raw in raw_components:
        key = component_dedupe_key(raw)
        grouped.setdefault(key, []).append(raw)
        raw_to_key[raw.raw_id] = key

    normalized: dict[str, NormalizedComponent] = {}
    for key, group in grouped.items():
        name = _first_value([comp.name for comp in group]) or "unknown"
        version = _first_value([comp.version for comp in group])
        purl = _first_value([normalize_purl(comp.purl) for comp in group])
        cpe = _first_value([normalize_cpe(comp.cpe) for comp in group])
        component_role = _first_value([comp.component_role for comp in group]) or "product_dependency"

        included_in_product_build = _resolve_included_in_build(group, component_role)
        included_in_runtime_artifact = _resolve_included_in_runtime(
            group,
            component_role,
            default_value=included_in_product_build,
        )

        evidence = [
            ComponentEvidence(
                raw_id=comp.raw_id,
                source_type=comp.source_type,
                tool_name=comp.tool_name,
                artifact_path=comp.artifact_path,
                raw_component_ref=comp.bom_ref,
                raw_name=comp.name,
                raw_version=comp.version,
                raw_purl=comp.purl,
                raw_cpe=comp.cpe,
                evidence_path=comp.evidence_path,
                confidence=comp.confidence,
                run_key=comp.run_key,
            )
            for comp in group
        ]

        sources = {comp.source_type for comp in group if comp.source_type}
        review_status, confidence = _resolve_review_and_confidence(len(sources))

        normalized[key] = NormalizedComponent(
            key=key,
            name=normalize_name(name),
            version=_normalize_value(version),
            purl=purl,
            cpe=cpe,
            component_role=component_role,
            included_in_product_build=included_in_product_build,
            included_in_runtime_artifact=included_in_runtime_artifact,
            confidence=confidence,
            review_status=review_status,
            notes=None,
            evidences=evidence,
        )

    return NormalizedComponentSet(components=normalized, raw_to_component_key=raw_to_key)


def _resolve_review_and_confidence(source_count: int) -> tuple[str, float]:
    if source_count >= 2:
        return "auto_accepted", CONFIDENCE_BY_SOURCE_COUNT.get(2, 0.9)
    return "needs_review", CONFIDENCE_BY_SOURCE_COUNT.get(1, 0.6)


def component_dedupe_key(raw: RawComponent) -> str:
    """Calcula la identidad estable usada para agrupar evidencias.

    Args:
        raw: Componente bruto extraído de una fuente técnica.

    Returns:
        Clave de deduplicación priorizando PURL, nombre/versión y CPE.

    Notes:
        El orden favorece PURL porque suele capturar ecosistema, nombre y
        versión. El CPE se usa como respaldo cuando no hay PURL fiable.
    """
    purl = normalize_purl(raw.purl)
    if purl:
        return f"purl:{purl}"

    name = normalize_name(raw.name or "unknown")
    version = _normalize_value(raw.version)

    if version:
        return f"name:{name}|version:{version}"

    cpe = normalize_cpe(raw.cpe)
    if cpe:
        return f"cpe:{cpe}"
    return f"name:{name}|version:unknown"


def normalize_purl(value: Optional[str]) -> Optional[str]:
    """Normaliza un Package URL para comparación determinista."""
    if not value:
        return None
    normalized = value.strip().strip("'\"").lower()
    if "?" in normalized:
        normalized = normalized.split("?", 1)[0]
    if "#" in normalized:
        normalized = normalized.split("#", 1)[0]
    normalized = normalized.rstrip(" .;,")
    return normalized or None


def normalize_cpe(value: Optional[str]) -> Optional[str]:
    """Normaliza un CPE eliminando ruido sintáctico no significativo."""
    if not value:
        return None
    normalized = value.strip().strip("'\"").lower().rstrip(" .;,")
    return normalized or None


def normalize_name(value: Optional[str]) -> str:
    """Normaliza nombres de componentes para agrupación por nombre/versión."""
    if not value:
        return "unknown"
    return " ".join(value.split()).lower()


def _normalize_value(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    stripped = value.strip().rstrip(" .;,")
    return stripped or None


def _first_value(values: list[Optional[str]]) -> Optional[str]:
    for value in values:
        if value:
            return value
    return None


def _resolve_included_in_build(group: list[RawComponent], component_role: str) -> bool:
    for comp in group:
        if comp.included_in_product_build is False:
            return False
    for comp in group:
        if comp.included_in_product_build is True:
            return True
    return True


def _resolve_included_in_runtime(
    group: list[RawComponent],
    component_role: str,
    default_value: bool,
) -> bool:
    for comp in group:
        if comp.included_in_runtime_artifact is False:
            return False
    for comp in group:
        if comp.included_in_runtime_artifact is True:
            return True
    return default_value


def _should_filter_component(component: RawComponent) -> bool:
    if component.purl or component.cpe:
        return False
    name = component.name or ""
    if not name:
        return True
    lowered = name.strip().lower()
    if lowered == "cmakelists.txt":
        return True
    suffix = Path(lowered).suffix
    if suffix in FILE_LIKE_SUFFIXES:
        return True
    if ("/" in lowered or "\\" in lowered) and suffix in FILE_LIKE_SUFFIXES:
        return True
    return False
