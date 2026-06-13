"""Persistencia transaccional de una ejecución de análisis.

El módulo traduce los modelos normalizados del ingestor al esquema relacional.
La persistencia se organiza en pasos explícitos para mantener trazabilidad entre
tool runs, artefactos, componentes, evidencias, vulnerabilidades y hallazgos.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Callable, Optional

from .artifact_evidence import build_artifact_evidence
from .bundle_metadata import VulnerabilityBundleSpec
from .config import IngestConfig
from .filesystem import file_info
from .models import NormalizedComponent, NormalizedComponentSet, NormalizedScaFinding, ParsedResults
from .tool_catalog import RunKeys

logger = logging.getLogger(__name__)

SCA_FINGERPRINT_ALGORITHM = "sca-v1:component-vulnerability-phase-match:sha256"
_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


@dataclass(frozen=True)
class PersistenceHooks:
    """Tabla de funciones inyectables usadas para persistir cada entidad.

    Notes:
        Esta indirección permite probar la orquestación de persistencia sin
        acoplarla a cursores reales ni a implementaciones concretas de loaders.
    """

    resolve_vulnerability_bundle: Callable[[Path], Optional[VulnerabilityBundleSpec]]
    get_or_create_project: Callable
    upsert_vulnerability_bundle: Callable
    create_analysis_execution: Callable
    demote_previous_execution_new_findings: Callable
    create_tool_run: Callable
    register_artifact: Callable
    upsert_product_component: Callable
    insert_component_source_evidence: Callable
    upsert_vulnerability: Callable
    insert_sca_finding: Callable
    insert_sast_finding: Callable
    insert_sast_location: Callable
    insert_compliance_finding: Callable
    insert_secret_finding: Callable
    insert_fuzzing_result: Callable
    insert_fuzzing_crash: Callable
    insert_hardening_result: Callable
    insert_firmware_analysis_result: Callable
    update_analysis_execution_status: Callable


def persist_execution(
    cursor,
    config: IngestConfig,
    parsed: ParsedResults,
    normalized_components: NormalizedComponentSet,
    hooks: PersistenceHooks,
    started_at: datetime,
) -> tuple[str, str]:
    """Persiste una ejecución completa y sus relaciones en una transacción.

    Args:
        cursor: Cursor DB-API activo dentro de una transacción.
        config: Metadatos de proyecto y ejecución.
        parsed: Resultado normalizado producido por los parsers.
        normalized_components: Inventario consolidado de componentes.
        hooks: Funciones concretas de persistencia por entidad.
        started_at: Marca temporal UTC usada para crear la ejecución.

    Returns:
        Identificador de la fila `analysis_execution` creada.

    Notes:
        Los estados `new` de ejecuciones previas se degradan después de cerrar
        correctamente la ejecución actual para conservar el sentido histórico de
        "nuevo" solo en la ejecución más reciente.
    """
    project_id = hooks.get_or_create_project(
        cursor,
        name=config.project_name,
        repo_url=config.repo_url,
        language=config.language,
        platform_type=config.platform_type,
        description=None,
    )

    bundle_spec = hooks.resolve_vulnerability_bundle(config.results_dir)
    bundle_id = None
    if bundle_spec:
        bundle_id = hooks.upsert_vulnerability_bundle(
            cursor,
            bundle_name=bundle_spec.bundle_name,
            bundle_version=bundle_spec.bundle_version,
            generated_at=bundle_spec.generated_at,
            imported_at=bundle_spec.imported_at,
            valid_until=bundle_spec.valid_until,
            sha256=bundle_spec.sha256,
            signature_verified=bundle_spec.signature_verified,
            status=bundle_spec.status,
            source_host_label=bundle_spec.source_host_label,
            import_method=bundle_spec.import_method,
            metadata_path=bundle_spec.metadata_path,
            nvd_context_path=bundle_spec.nvd_context_path,
            nvd_context_sha256=bundle_spec.nvd_context_sha256,
            notes=bundle_spec.notes,
        )

    execution_id = hooks.create_analysis_execution(
        cursor,
        project_id=project_id,
        vulnerability_bundle_id=bundle_id,
        execution_type=config.execution_type,
        pipeline_id=config.pipeline_id,
        build_number=config.build_number,
        source_pipeline_id=config.source_pipeline_id,
        source_build_number=config.source_build_number,
        branch=config.branch,
        commit_sha=config.commit_sha,
        status="running",
        trigger_type=config.trigger_type,
        notes=None,
        started_at=started_at,
    )

    tool_run_ids = _persist_tool_runs(cursor, parsed, execution_id, hooks)
    artifact_ids = _persist_artifacts(cursor, parsed, tool_run_ids, hooks)
    component_ids, evidence_ids, component_evidence_index = _persist_components(
        cursor,
        execution_id,
        normalized_components,
        tool_run_ids,
        artifact_ids,
        hooks,
    )
    vulnerability_ids = _persist_vulnerabilities(cursor, parsed, hooks)

    _persist_sca_findings(
        cursor,
        parsed,
        normalized_components,
        tool_run_ids,
        component_ids,
        evidence_ids,
        component_evidence_index,
        vulnerability_ids,
        hooks,
    )
    _persist_sast_findings(cursor, parsed, tool_run_ids, hooks)
    _persist_compliance_findings(cursor, parsed, tool_run_ids, hooks)
    _persist_secret_findings(cursor, parsed, tool_run_ids, hooks)
    _persist_fuzzing(cursor, parsed, tool_run_ids, hooks)
    _persist_hardening(cursor, parsed, tool_run_ids, artifact_ids, hooks)
    _persist_firmware_summary(cursor, parsed, tool_run_ids, artifact_ids, hooks)

    hooks.update_analysis_execution_status(
        cursor,
        execution_id=execution_id,
        status="success",
        finished_at=datetime.now(timezone.utc),
        notes=None,
    )
    hooks.demote_previous_execution_new_findings(
        cursor,
        project_id=project_id,
        current_execution_id=execution_id,
    )
    return execution_id, project_id


def _persist_tool_runs(cursor, parsed: ParsedResults, execution_id: str, hooks: PersistenceHooks) -> dict[str, str]:
    tool_run_ids: dict[str, str] = {}
    for plan in parsed.tool_runs:
        tool_run_ids[plan.run_key] = hooks.create_tool_run(
            cursor,
            execution_id=execution_id,
            tool_name=plan.tool_name,
            tool_version=plan.tool_version,
            started_at=plan.started_at,
            finished_at=plan.finished_at,
            exit_code=plan.exit_code,
            status=plan.status,
            config_hash=plan.config_hash,
            command_summary=plan.command_summary,
        )
    return tool_run_ids


def _persist_artifacts(
    cursor,
    parsed: ParsedResults,
    tool_run_ids: dict[str, str],
    hooks: PersistenceHooks,
) -> dict[str, str]:
    artifact_ids: dict[str, str] = {}
    for artifact in parsed.artifacts:
        tool_run_id = tool_run_ids.get(artifact.run_key)
        if not tool_run_id:
            logger.warning("Skipping artifact without tool_run: %s", artifact.path)
            continue
        artifact_path = Path(artifact.path)
        sha256, size_bytes = file_info(artifact_path)
        evidence = build_artifact_evidence(
            artifact_path,
            artifact_type=artifact.artifact_type,
            tool_name=artifact.tool_name,
        )
        artifact_id = hooks.register_artifact(
            cursor,
            tool_run_id=tool_run_id,
            artifact_type=artifact.artifact_type,
            logical_name=artifact.logical_name,
            storage_uri=artifact.path,
            sha256=sha256,
            size_bytes=size_bytes,
            evidence=evidence,
        )
        artifact_ids[artifact.path] = artifact_id
    return artifact_ids


def _persist_components(
    cursor,
    execution_id: str,
    normalized_components: NormalizedComponentSet,
    tool_run_ids: dict[str, str],
    artifact_ids: dict[str, str],
    hooks: PersistenceHooks,
) -> tuple[dict[str, str], dict[str, str], dict[str, list[dict[str, str | None]]]]:
    component_ids: dict[str, str] = {}
    evidence_ids: dict[str, str] = {}
    component_evidence_index: dict[str, list[dict[str, str | None]]] = {}
    for component in normalized_components.components.values():
        component_id = hooks.upsert_product_component(
            cursor,
            execution_id=execution_id,
            name=component.name,
            version=component.version,
            purl=component.purl,
            cpe=component.cpe,
            component_role=component.component_role,
            included_in_product_build=component.included_in_product_build,
            included_in_runtime_artifact=component.included_in_runtime_artifact,
            confidence=component.confidence,
            manually_reviewed=False,
            review_status=component.review_status,
            notes=component.notes,
        )
        component_ids[component.key] = component_id

        for evidence in component.evidences:
            tool_run_id = None
            if evidence.run_key:
                tool_run_id = tool_run_ids.get(evidence.run_key)
            elif evidence.tool_name:
                tool_run_id = tool_run_ids.get(evidence.tool_name)
            artifact_id = artifact_ids.get(evidence.artifact_path) if evidence.artifact_path else None
            evidence_id = hooks.insert_component_source_evidence(
                cursor,
                product_component_id=component_id,
                source_type=evidence.source_type,
                tool_run_id=tool_run_id,
                artifact_id=artifact_id,
                raw_component_ref=evidence.raw_component_ref,
                raw_name=evidence.raw_name,
                raw_version=evidence.raw_version,
                raw_purl=evidence.raw_purl,
                raw_cpe=evidence.raw_cpe,
                evidence_path=evidence.evidence_path,
                confidence=evidence.confidence,
            )
            evidence_ids[evidence.raw_id] = evidence_id
            component_evidence_index.setdefault(component.key, []).append(
                {
                    "evidence_id": evidence_id,
                    "source_type": evidence.source_type,
                    "artifact_path": evidence.artifact_path,
                    "raw_id": evidence.raw_id,
                }
            )
    return component_ids, evidence_ids, component_evidence_index


def _persist_vulnerabilities(
    cursor,
    parsed: ParsedResults,
    hooks: PersistenceHooks,
) -> dict[str, str]:
    vulnerability_ids: dict[str, str] = {}
    identity_ids: dict[str, str] = {}
    for vuln in parsed.vulnerabilities:
        key = f"{vuln.source}|{vuln.vulnerability_id}"
        if key in vulnerability_ids:
            continue
        identity_key = _vulnerability_identity_key(vuln.source, vuln.vulnerability_id)
        existing_id = identity_ids.get(identity_key)
        if existing_id:
            vulnerability_ids[key] = existing_id
            continue
        vuln_id = hooks.upsert_vulnerability(
            cursor,
            vulnerability_id=vuln.vulnerability_id,
            source=vuln.source,
            description=vuln.description,
            base_severity=vuln.base_severity,
            cvss_score=vuln.cvss_score,
            cvss_vector=vuln.cvss_vector,
            epss_score=vuln.epss_score,
            epss_percentile=vuln.epss_percentile,
            cwe_ids=vuln.cwe_ids,
            data_source_url=vuln.data_source_url,
            reference_urls=vuln.reference_urls,
            risk_score=vuln.risk_score,
        )
        vulnerability_ids[key] = vuln_id
        identity_ids[identity_key] = vuln_id
    return vulnerability_ids


def _vulnerability_identity_key(source: str, vulnerability_id: str) -> str:
    cleaned_id = vulnerability_id.strip().upper()
    if _CVE_PATTERN.fullmatch(cleaned_id):
        return f"cve:{cleaned_id}"
    return f"{source.strip().lower()}|{vulnerability_id.strip().lower()}"


def _persist_sca_findings(
    cursor,
    parsed: ParsedResults,
    normalized_components: NormalizedComponentSet,
    tool_run_ids: dict[str, str],
    component_ids: dict[str, str],
    evidence_ids: dict[str, str],
    component_evidence_index: dict[str, list[dict[str, str | None]]],
    vulnerability_ids: dict[str, str],
    hooks: PersistenceHooks,
) -> None:
    for finding in parsed.sca_findings:
        tool_run_id = tool_run_ids.get(finding.run_key or finding.tool_name)
        if not tool_run_id:
            logger.warning("Skipping SCA finding without tool_run: %s", finding.tool_name)
            continue
        component_key = normalized_components.raw_to_component_key.get(finding.component_raw_id)
        if not component_key:
            logger.warning("Skipping SCA finding without component: %s", finding.component_raw_id)
            continue
        component = normalized_components.components[component_key]
        product_component_id = component_ids[component_key]
        vuln_id = vulnerability_ids.get(finding.vulnerability_key)
        if not vuln_id:
            logger.warning("Skipping SCA finding without vulnerability: %s", finding.vulnerability_key)
            continue

        product_impact = resolve_product_impact(component)
        preferred_sources = preferred_sources_for_finding(finding)
        source_evidence_id = select_evidence_id(
            component_key=component_key,
            preferred_sources=preferred_sources,
            component_evidence_index=component_evidence_index,
            evidence_ids=evidence_ids,
            fallback_raw_id=finding.source_evidence_raw_id,
        )

        hooks.insert_sca_finding(
            cursor,
            tool_run_id=tool_run_id,
            product_component_id=product_component_id,
            vulnerability_id=vuln_id,
            source_evidence_id=source_evidence_id,
            match_type=finding.match_type,
            reported_severity=finding.reported_severity,
            detection_phase=finding.detection_phase,
            product_impact=product_impact,
            fix_available=finding.fix_available,
            fix_versions=finding.fix_versions,
            fingerprint=finding.fingerprint or sca_fingerprint(component, finding),
            fingerprint_algorithm=finding.fingerprint_algorithm or SCA_FINGERPRINT_ALGORITHM,
            scanner_evidence=finding.scanner_evidence,
        )


def sca_fingerprint(component: NormalizedComponent, finding: NormalizedScaFinding) -> str:
    """Calcula el fingerprint estable de un hallazgo SCA.

    Args:
        component: Componente normalizado afectado.
        finding: Hallazgo SCA con vulnerabilidad, fase y tipo de coincidencia.

    Returns:
        SHA-256 hexadecimal usado para correlacionar hallazgos entre ejecuciones.

    Notes:
        La semilla evita rutas de artefacto y datos volátiles para que el triage
        sobreviva a cambios de pipeline que no alteran la identidad del riesgo.
    """
    component_identity = (
        component.purl
        or component.cpe
        or f"name:{component.name}|version:{component.version or 'unknown'}"
    )
    seed = "|".join(
        [
            "sca",
            _fingerprint_part(finding.vulnerability_key),
            _fingerprint_part(component_identity),
            _fingerprint_part(finding.detection_phase),
            _fingerprint_part(finding.match_type),
        ]
    )
    return sha256(seed.encode("utf-8")).hexdigest()


def _fingerprint_part(value: str | None) -> str:
    return " ".join((value or "unknown").strip().lower().split())


def _persist_sast_findings(
    cursor,
    parsed: ParsedResults,
    tool_run_ids: dict[str, str],
    hooks: PersistenceHooks,
) -> None:
    for finding in parsed.sast_findings:
        tool_run_id = tool_run_ids.get(finding.run_key or finding.tool_name)
        if not tool_run_id:
            logger.warning("Skipping SAST finding without tool_run: %s", finding.tool_name)
            continue
        finding_id = hooks.insert_sast_finding(
            cursor,
            tool_run_id=tool_run_id,
            rule_id=finding.rule_id,
            rule_name=finding.rule_name,
            message=finding.message,
            severity=finding.severity,
            security_severity=finding.security_severity,
            precision=finding.precision,
            category=finding.category,
            cwe_ids=finding.cwe_ids,
            fingerprint=finding.fingerprint,
            fingerprint_algorithm=finding.fingerprint_algorithm,
        )
        for location in finding.locations:
            hooks.insert_sast_location(
                cursor,
                finding_id=finding_id,
                file_path=location.file_path,
                start_line=location.start_line,
                end_line=location.end_line,
                start_column=location.start_column,
                end_column=location.end_column,
                function_name=location.function_name,
                message=location.message,
            )


def _persist_compliance_findings(
    cursor,
    parsed: ParsedResults,
    tool_run_ids: dict[str, str],
    hooks: PersistenceHooks,
) -> None:
    for finding in parsed.compliance_findings:
        tool_run_id = tool_run_ids.get(finding.run_key or finding.tool_name)
        if not tool_run_id:
            logger.warning("Skipping compliance finding without tool_run: %s", finding.tool_name)
            continue
        hooks.insert_compliance_finding(
            cursor,
            tool_run_id=tool_run_id,
            standard=finding.standard,
            rule_id=finding.rule_id,
            rule_name=finding.rule_name,
            message=finding.message,
            severity=finding.severity,
            file_path=finding.file_path,
            start_line=finding.start_line,
        )


def _persist_secret_findings(
    cursor,
    parsed: ParsedResults,
    tool_run_ids: dict[str, str],
    hooks: PersistenceHooks,
) -> None:
    for finding in parsed.secret_findings:
        tool_run_id = tool_run_ids.get(finding.run_key or finding.tool_name)
        if not tool_run_id:
            logger.warning("Skipping secret finding without tool_run: %s", finding.tool_name)
            continue
        hooks.insert_secret_finding(
            cursor,
            tool_run_id=tool_run_id,
            detector=finding.detector,
            rule_id=finding.rule_id,
            description=finding.description,
            file_path=finding.file_path,
            start_line=finding.start_line,
            end_line=finding.end_line,
            fingerprint=finding.fingerprint,
            fingerprint_algorithm=finding.fingerprint_algorithm,
        )


def _persist_fuzzing(
    cursor,
    parsed: ParsedResults,
    tool_run_ids: dict[str, str],
    hooks: PersistenceHooks,
) -> None:
    fuzzing_result_ids: dict[str, str] = {}
    for result in parsed.fuzzing_results:
        tool_run_id = tool_run_ids.get(result.run_key or result.tool_name)
        if not tool_run_id:
            logger.warning("Skipping fuzzing result without tool_run: %s", result.tool_name)
            continue
        fuzzing_result_ids[result.harness_name] = hooks.insert_fuzzing_result(
            cursor,
            tool_run_id=tool_run_id,
            harness_name=result.harness_name,
            corpus_count=result.corpus_count,
            execs_total=result.execs_total,
            execs_per_sec=result.execs_per_sec,
            coverage_units=result.coverage_units,
            peak_rss_mb=result.peak_rss_mb,
            status=result.status,
            persistent_corpus_used=result.persistent_corpus_used,
            persistent_synced=result.persistent_synced,
        )

    for crash in parsed.fuzzing_crashes:
        result_id = fuzzing_result_ids.get(crash.harness_name)
        if not result_id:
            continue
        hooks.insert_fuzzing_crash(
            cursor,
            fuzzing_result_id=result_id,
            crash_type=crash.crash_type,
            signal=crash.signal,
            sanitizer=crash.sanitizer,
            stacktrace_hash=crash.stacktrace_hash,
        )


def _persist_hardening(
    cursor,
    parsed: ParsedResults,
    tool_run_ids: dict[str, str],
    artifact_ids: dict[str, str],
    hooks: PersistenceHooks,
) -> None:
    for result in parsed.hardening_results:
        tool_run_id = tool_run_ids.get(result.run_key or result.tool_name)
        if not tool_run_id:
            logger.warning("Skipping hardening result without tool_run: %s", result.tool_name)
            continue
        artifact_id = artifact_ids.get(result.artifact_path or result.binary_path)
        if not artifact_id:
            logger.warning("Skipping hardening result without artifact: %s", result.binary_path)
            continue
        hooks.insert_hardening_result(
            cursor,
            tool_run_id=tool_run_id,
            artifact_id=artifact_id,
            binary_path=result.binary_path,
            arch=result.arch,
            nx=result.nx,
            pie=result.pie,
            relro=result.relro,
            canary=result.canary,
            fortify_source=result.fortify_source,
            stripped=result.stripped,
            passed=result.passed,
        )


def _persist_firmware_summary(
    cursor,
    parsed: ParsedResults,
    tool_run_ids: dict[str, str],
    artifact_ids: dict[str, str],
    hooks: PersistenceHooks,
) -> None:
    if not parsed.firmware_summary:
        return

    firmware_summary = parsed.firmware_summary
    tool_run_id = tool_run_ids.get(firmware_summary.run_key or firmware_summary.tool_name)
    artifact_id = artifact_ids.get(firmware_summary.firmware_artifact_path)
    if tool_run_id and artifact_id:
        hooks.insert_firmware_analysis_result(
            cursor,
            tool_run_id=tool_run_id,
            firmware_artifact_id=artifact_id,
            target_type=firmware_summary.target_type,
            modules_executed=firmware_summary.modules_executed,
            findings_count=firmware_summary.findings_count,
            cve_binary_tool_used=firmware_summary.cve_binary_tool_used,
            sbom_generated=firmware_summary.sbom_generated,
        )
    else:
        logger.warning("Skipping firmware summary without tool_run or artifact")


def resolve_product_impact(component: NormalizedComponent) -> bool:
    """Determina si un componente vulnerable afecta al producto entregable."""
    if component.component_role == "optional_dependency" and not (
        component.included_in_product_build or component.included_in_runtime_artifact
    ):
        return False
    return component.included_in_product_build or component.included_in_runtime_artifact


def preferred_sources_for_finding(finding: NormalizedScaFinding) -> list[str]:
    """Prioriza evidencias de componente según la herramienta que reporta SCA."""
    run_key = (finding.run_key or "").lower()
    if run_key.startswith(RunKeys.GRYPE_MANUAL):
        return ["manual_manifest"]
    if run_key.startswith(RunKeys.GRYPE_SOURCE):
        return ["syft_sbom"]
    if run_key.startswith(RunKeys.EMBA_VEX):
        return ["emba_sbom"]
    if run_key.startswith(RunKeys.OWASPDC):
        return ["syft_sbom", "manual_manifest", "emba_sbom"]
    if finding.detection_phase == "firmware":
        return ["emba_sbom"]
    return []


def select_evidence_id(
    component_key: str,
    preferred_sources: list[str],
    component_evidence_index: dict[str, list[dict[str, str | None]]],
    evidence_ids: dict[str, str],
    fallback_raw_id: str | None,
) -> str | None:
    """Selecciona la evidencia más representativa para un hallazgo SCA.

    Args:
        component_key: Clave normalizada del componente afectado.
        preferred_sources: Fuentes preferidas para la herramienta que reportó el
            hallazgo.
        component_evidence_index: Evidencias disponibles por componente.
        evidence_ids: Mapa de identificador bruto a fila persistida.
        fallback_raw_id: Evidencia indicada directamente por el parser.

    Returns:
        Identificador persistido de `component_source_evidence` o `None`.

    Notes:
        Primero respeta la evidencia explícita si coincide con la fuente
        preferida; después cae a la mejor evidencia disponible para mantener la
        trazabilidad aun cuando la herramienta no aporte una referencia directa.
    """
    entries = component_evidence_index.get(component_key, [])
    if fallback_raw_id:
        fallback_id = evidence_ids.get(fallback_raw_id)
        if fallback_id:
            for entry in entries:
                if entry.get("evidence_id") == fallback_id:
                    if not preferred_sources or entry.get("source_type") in preferred_sources:
                        return fallback_id
    for source in preferred_sources:
        for entry in entries:
            if entry.get("source_type") == source:
                return entry.get("evidence_id")
    if fallback_raw_id and fallback_raw_id in evidence_ids:
        return evidence_ids[fallback_raw_id]
    if entries:
        return entries[0].get("evidence_id")
    return None
