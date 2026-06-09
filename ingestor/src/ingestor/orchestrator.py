"""Orquestación de la ingesta de resultados DevSecOps.

Este módulo concentra la detección de artefactos, la invocación de parsers,
la normalización de componentes y la persistencia transaccional. No contiene
lógica específica de SQL ni detalles de formato más allá de las rutas esperadas
por cada herramienta.

Notes:
    La dirección de dependencias se mantiene deliberadamente desde la CLI hacia
    parsers/loaders para que los parsers no conozcan PostgreSQL y los loaders no
    conozcan la estructura física de los resultados de Jenkins.
"""

from __future__ import annotations

import logging
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import bundle_metadata
from .bundle_metadata import (
    LEGACY_BUNDLE_MANIFEST_PATHS,
    VulnerabilityBundleSpec,
    resolve_vulnerability_bundle,
)
from .config import IngestConfig
from .db import Database
from .filesystem import resolve_path
from .models import (
    ArtifactSpec,
    IngestSummary,
    NormalizedComponent,
    NormalizedComponentSet,
    NormalizedFirmwareSummary,
    NormalizedScaFinding,
    ParsedResults,
)
from .normalize import normalize_components
from .parse_context import ParsedResultsBuilder as ParseContext, load_tool_run_metadata
from .execution_persistence import (
    PersistenceHooks,
    persist_execution,
    preferred_sources_for_finding,
    resolve_product_impact,
    select_evidence_id,
)
from .parsers.checksec import parse_checksec
from .parsers.coverity import parse_coverity_compliance, parse_coverity_sast
from .parsers.cyclonedx import parse_cyclonedx_components
from .parsers.cyclonedx_vex import parse_cyclonedx_vex
from .parsers.emba import parse_f50_aggregator
from .parsers.fuzzing import detect_libfuzzer_sanitizers, parse_libfuzzer
from .parsers.gitleaks import parse_gitleaks
from .parsers.grype import parse_grype
from .parsers.owaspdc import parse_owasp_dependency_check
from .parsers.sarif_codeql import parse_sarif_codeql
from .source_execution_resolver import resolve_source_execution
from .loaders.artifact_loader import register_artifact
from .loaders.component_loader import insert_component_source_evidence, upsert_product_component
from .loaders.compliance_loader import insert_compliance_finding
from .loaders.execution_loader import (
    create_analysis_execution,
    create_tool_run,
    demote_previous_execution_new_findings,
    get_or_create_project,
    update_analysis_execution_status,
)
from .loaders.firmware_loader import insert_firmware_analysis_result
from .loaders.fuzzing_loader import insert_fuzzing_crash, insert_fuzzing_result
from .loaders.hardening_loader import insert_hardening_result
from .loaders.sast_loader import insert_sast_finding, insert_sast_location
from .loaders.sca_loader import insert_sca_finding
from .loaders.secret_loader import insert_secret_finding
from .loaders.vulnerability_loader import upsert_vulnerability
from .loaders.vulnerability_bundle_loader import upsert_vulnerability_bundle
from .tool_catalog import RunKeys, tool_name_for

logger = logging.getLogger(__name__)


def _persistence_hooks() -> PersistenceHooks:
    return PersistenceHooks(
        resolve_vulnerability_bundle=_resolve_vulnerability_bundle,
        get_or_create_project=get_or_create_project,
        upsert_vulnerability_bundle=upsert_vulnerability_bundle,
        create_analysis_execution=create_analysis_execution,
        demote_previous_execution_new_findings=demote_previous_execution_new_findings,
        create_tool_run=create_tool_run,
        register_artifact=register_artifact,
        upsert_product_component=upsert_product_component,
        insert_component_source_evidence=insert_component_source_evidence,
        upsert_vulnerability=upsert_vulnerability,
        insert_sca_finding=insert_sca_finding,
        insert_sast_finding=insert_sast_finding,
        insert_sast_location=insert_sast_location,
        insert_compliance_finding=insert_compliance_finding,
        insert_secret_finding=insert_secret_finding,
        insert_fuzzing_result=insert_fuzzing_result,
        insert_fuzzing_crash=insert_fuzzing_crash,
        insert_hardening_result=insert_hardening_result,
        insert_firmware_analysis_result=insert_firmware_analysis_result,
        update_analysis_execution_status=update_analysis_execution_status,
    )


def ingest(config: IngestConfig) -> IngestSummary:
    """Ejecuta una ingesta completa a partir de la configuración recibida.

    Args:
        config: Configuración validada de proyecto, ejecución, rutas y conexión
            a base de datos.

    Returns:
        Resumen cuantitativo de los artefactos y hallazgos detectados.

    Raises:
        ValueError: Si falta el DSN en una ingesta real o la configuración no
            cumple las restricciones mínimas.
        Exception: Propaga errores de parsing o persistencia tras marcar la
            ejecución como fallida cuando ya existe un identificador persistido.

    Notes:
        El modo dry-run no abre conexión a PostgreSQL; solo parsea y resume.
    """
    config.validate()

    parsed = parse_results(
        config.results_dir,
        execution_type=config.execution_type,
        source_root=config.source_root,
    )
    normalized_components = normalize_components(parsed.raw_components)
    summary = build_summary(parsed, normalized_components)

    if config.dry_run:
        log_summary(summary)
        return summary

    if not config.dsn:
        raise ValueError("dsn is required for non-dry-run ingestion")

    db = Database(config.dsn)
    execution_id: Optional[str] = None
    now = datetime.now(timezone.utc)

    try:
        with db.transaction() as cursor:
            config = _resolve_offline_source_config(cursor, config)
            execution_id, project_id = persist_execution(
                cursor,
                config=config,
                parsed=parsed,
                normalized_components=normalized_components,
                hooks=_persistence_hooks(),
                started_at=now,
            )
            summary = replace(
                summary,
                execution_id=str(execution_id),
                project_id=str(project_id),
            )
    except Exception as exc:
        logger.exception("Ingestion failed")
        if execution_id:
            try:
                with db.transaction() as cursor:
                    update_analysis_execution_status(
                        cursor,
                        execution_id=execution_id,
                        status="failed",
                        finished_at=datetime.now(timezone.utc),
                        notes=str(exc)[:1000],
                    )
            except Exception:
                logger.exception("Failed to update analysis_execution status")
        raise

    log_summary(summary)
    return summary


def _resolve_offline_source_config(cursor, config: IngestConfig) -> IngestConfig:
    if config.execution_type != "offline_reanalysis" or config.source_pipeline_id:
        return config

    source_execution = resolve_source_execution(
        cursor,
        project_name=config.project_name,
        source_build_number=config.source_build_number,
    )
    if source_execution is None:
        raise ValueError(
            "offline_reanalysis source_pipeline_id could not be resolved from existing ci_pipeline executions"
        )

    return replace(
        config,
        source_pipeline_id=source_execution.pipeline_id,
        source_build_number=source_execution.build_number,
    )


def parse_results(
    results_dir: Path,
    execution_type: str = "ci_pipeline",
    source_root: Path | None = None,
) -> ParsedResults:
    """Parsea los artefactos conocidos del directorio de resultados.

    Args:
        results_dir: Raíz del árbol generado por el pipeline o por un reanálisis.
        execution_type: Tipo de ejecución usado para activar reglas específicas,
            como el consumo de Grype sobre SBOM de EMBA en reanálisis offline.
        source_root: Raíz opcional del código fuente para normalizar rutas SAST.

    Returns:
        Contenedor normalizado con tool runs, artefactos, componentes,
        vulnerabilidades y hallazgos detectados.

    Notes:
        La ausencia de un artefacto esperado no es un error fatal: se registra
        en logs y se continúa con el resto de fuentes disponibles.
    """
    ctx = ParseContext(
        results_dir=results_dir,
        execution_type=(execution_type or "ci_pipeline").strip().lower(),
        tool_runs={},
        tool_run_metadata=load_tool_run_metadata(results_dir),
        artifacts=[],
        sast_findings=[],
        compliance_findings=[],
        secret_findings=[],
        raw_components=[],
        vulnerabilities=[],
        sca_findings=[],
        fuzzing_results=[],
        fuzzing_crashes=[],
        hardening_results=[],
    )

    _parse_sast(ctx, source_root=source_root)
    _parse_compliance(ctx, source_root=source_root)
    _parse_secrets(ctx)
    _parse_sca(ctx)
    _parse_sbom_inventory(ctx)
    _parse_emba(ctx)
    _parse_hardening(ctx)
    _parse_fuzzing(ctx)

    return ParsedResults(
        tool_runs=list(ctx.tool_runs.values()),
        artifacts=_dedupe_artifacts(ctx.artifacts),
        sast_findings=ctx.sast_findings,
        compliance_findings=ctx.compliance_findings,
        secret_findings=ctx.secret_findings,
        raw_components=ctx.raw_components,
        vulnerabilities=ctx.vulnerabilities,
        sca_findings=ctx.sca_findings,
        fuzzing_results=ctx.fuzzing_results,
        fuzzing_crashes=ctx.fuzzing_crashes,
        hardening_results=ctx.hardening_results,
        firmware_summary=ctx.firmware_summary,
    )


def _parse_sast(ctx: ParseContext, source_root: Path | None = None) -> None:
    codeql_path = ctx.results_dir / "sast" / "codeql.sarif"
    if codeql_path.exists():
        ctx.ensure_tool(RunKeys.CODEQL)
        ctx.add_artifact(RunKeys.CODEQL, "sarif", codeql_path)
        ctx.sast_findings.extend(
            [
                replace(f, run_key=RunKeys.CODEQL)
                for f in parse_sarif_codeql(
                    codeql_path,
                    tool_name=tool_name_for(RunKeys.CODEQL) or "codeql",
                )
            ]
        )
    else:
        logger.info("Missing CodeQL SARIF")

    coverity_sast_path = ctx.results_dir / "sast" / "coverity-standard.json"
    if coverity_sast_path.exists():
        ctx.ensure_tool(RunKeys.COVERITY_SAST)
        ctx.add_artifact(RunKeys.COVERITY_SAST, "json", coverity_sast_path)
        ctx.sast_findings.extend(
            [
                replace(f, run_key=RunKeys.COVERITY_SAST)
                for f in parse_coverity_sast(
                    coverity_sast_path,
                    tool_name="coverity-standard",
                    source_root=str(source_root) if source_root is not None else None,
                )
            ]
        )
    else:
        logger.info("Missing Coverity SAST JSON")


def _parse_compliance(ctx: ParseContext, source_root: Path | None = None) -> None:
    cert_path = ctx.results_dir / "compliance" / "coverity-cert.json"
    if cert_path.exists():
        ctx.ensure_tool(RunKeys.COVERITY_CERT)
        ctx.add_artifact(RunKeys.COVERITY_CERT, "json", cert_path)
        ctx.compliance_findings.extend(
            [
                replace(f, run_key=RunKeys.COVERITY_CERT)
                for f in parse_coverity_compliance(
                    cert_path,
                    standard="CERT_C",
                    tool_name="coverity-cert",
                    source_root=str(source_root) if source_root is not None else None,
                )
            ]
        )
    else:
        logger.info("Missing Coverity CERT JSON")

    misra_path = ctx.results_dir / "compliance" / "coverity-misra.json"
    if misra_path.exists():
        ctx.ensure_tool(RunKeys.COVERITY_MISRA)
        ctx.add_artifact(RunKeys.COVERITY_MISRA, "json", misra_path)
        ctx.compliance_findings.extend(
            [
                replace(f, run_key=RunKeys.COVERITY_MISRA)
                for f in parse_coverity_compliance(
                    misra_path,
                    standard="MISRA_C_2012",
                    tool_name="coverity-misra",
                    source_root=str(source_root) if source_root is not None else None,
                )
            ]
        )
    else:
        logger.info("Missing Coverity MISRA JSON")


def _parse_secrets(ctx: ParseContext) -> None:
    gitleaks_path = ctx.results_dir / "sast" / "gitleaks.json"
    if gitleaks_path.exists():
        ctx.ensure_tool(RunKeys.GITLEAKS)
        ctx.add_artifact(RunKeys.GITLEAKS, "json", gitleaks_path)
        ctx.secret_findings.extend(
            [
                replace(f, run_key=RunKeys.GITLEAKS)
                for f in parse_gitleaks(
                    gitleaks_path,
                    tool_name=tool_name_for(RunKeys.GITLEAKS) or "gitleaks",
                )
            ]
        )
    else:
        logger.info("Missing Gitleaks JSON")


def _parse_sca(ctx: ParseContext) -> None:
    grype_source_path = ctx.results_dir / "sca" / "grype-source.json"
    if grype_source_path.exists():
        ctx.ensure_tool(RunKeys.GRYPE_SOURCE)
        ctx.add_artifact(RunKeys.GRYPE_SOURCE, "json", grype_source_path)
        comps, vulns, finds = parse_grype(grype_source_path, detection_phase="sbom")
        ctx.raw_components.extend([replace(c, run_key=RunKeys.GRYPE_SOURCE) for c in comps])
        ctx.vulnerabilities.extend(vulns)
        ctx.sca_findings.extend([replace(f, run_key=RunKeys.GRYPE_SOURCE) for f in finds])
    else:
        logger.info("Missing Grype source JSON")

    grype_manual_path = ctx.results_dir / "sca" / "grype-manual-manifest.json"
    if grype_manual_path.exists():
        ctx.ensure_tool(RunKeys.GRYPE_MANUAL)
        ctx.add_artifact(RunKeys.GRYPE_MANUAL, "json", grype_manual_path)
        comps, vulns, finds = parse_grype(grype_manual_path, detection_phase="sbom")
        ctx.raw_components.extend([replace(c, run_key=RunKeys.GRYPE_MANUAL) for c in comps])
        ctx.vulnerabilities.extend(vulns)
        ctx.sca_findings.extend([replace(f, run_key=RunKeys.GRYPE_MANUAL) for f in finds])
    else:
        logger.info("Missing Grype manual manifest JSON")

    grype_emba_path = ctx.results_dir / "sca" / "grype-emba.json"
    if ctx.execution_type == "offline_reanalysis" and grype_emba_path.exists():
        ctx.ensure_tool(RunKeys.GRYPE_EMBA)
        ctx.add_artifact(RunKeys.GRYPE_EMBA, "json", grype_emba_path)
        comps, vulns, finds = parse_grype(grype_emba_path, detection_phase="firmware")
        ctx.raw_components.extend([replace(c, run_key=RunKeys.GRYPE_EMBA) for c in comps])
        ctx.vulnerabilities.extend(vulns)
        ctx.sca_findings.extend([replace(f, run_key=RunKeys.GRYPE_EMBA) for f in finds])
    elif grype_emba_path.exists():
        logger.info("Ignoring Grype EMBA JSON outside offline reanalysis")
    elif ctx.execution_type == "offline_reanalysis" and (
        ctx.results_dir / "emba" / "SBOM" / "EMBA_cyclonedx_sbom.json"
    ).exists():
        logger.warning("Missing Grype EMBA JSON for offline reanalysis")

    owasp_path = ctx.results_dir / "sca" / "owaspdc.json"
    if owasp_path.exists():
        ctx.ensure_tool(RunKeys.OWASPDC)
        ctx.add_artifact(RunKeys.OWASPDC, "json", owasp_path)
        comps, vulns, finds = parse_owasp_dependency_check(owasp_path)
        ctx.raw_components.extend([replace(c, run_key=RunKeys.OWASPDC) for c in comps])
        ctx.vulnerabilities.extend(vulns)
        ctx.sca_findings.extend([replace(f, run_key=RunKeys.OWASPDC) for f in finds])
    else:
        logger.info("Missing OWASP Dependency-Check JSON")


def _parse_sbom_inventory(ctx: ParseContext) -> None:
    sbom_source_path = ctx.results_dir / "sca" / "sbom-source.cyclonedx.json"
    if sbom_source_path.exists():
        ctx.ensure_tool(RunKeys.SYFT)
        ctx.add_artifact(RunKeys.SYFT, "sbom", sbom_source_path)
        comps = parse_cyclonedx_components(
            sbom_source_path,
            source_type="syft_sbom",
            tool_name=tool_name_for(RunKeys.SYFT) or "syft",
        )
        ctx.raw_components.extend([replace(c, run_key=RunKeys.SYFT) for c in comps])
    else:
        logger.info("Missing Syft SBOM")

    manual_manifest_path = ctx.results_dir / "sca" / "manual-manifest.cdx.json"
    if manual_manifest_path.exists():
        ctx.ensure_tool(RunKeys.MANUAL_MANIFEST)
        ctx.add_artifact(RunKeys.MANUAL_MANIFEST, "sbom", manual_manifest_path)
        comps = parse_cyclonedx_components(
            manual_manifest_path,
            source_type="manual_manifest",
            tool_name=tool_name_for(RunKeys.MANUAL_MANIFEST) or "manual-manifest",
        )
        ctx.raw_components.extend([replace(c, run_key=RunKeys.MANUAL_MANIFEST) for c in comps])
    else:
        logger.info("Missing manual manifest SBOM")

    emba_sbom_path = ctx.results_dir / "emba" / "SBOM" / "EMBA_cyclonedx_sbom.json"
    if emba_sbom_path.exists():
        ctx.ensure_tool(RunKeys.EMBA_SBOM)
        ctx.add_artifact(RunKeys.EMBA_SBOM, "sbom", emba_sbom_path)
        comps = parse_cyclonedx_components(
            emba_sbom_path,
            source_type="emba_sbom",
            tool_name=tool_name_for(RunKeys.EMBA_SBOM) or "emba",
        )
        ctx.raw_components.extend([replace(c, run_key=RunKeys.EMBA_SBOM) for c in comps])
    else:
        logger.info("Missing EMBA CycloneDX SBOM")


def _parse_emba(ctx: ParseContext) -> None:
    emba_sbom_path = ctx.results_dir / "emba" / "SBOM" / "EMBA_cyclonedx_sbom.json"
    emba_vex_path = ctx.results_dir / "emba" / "SBOM" / "EMBA_cyclonedx_vex_sbom.json"
    if emba_vex_path.exists():
        ctx.ensure_tool(RunKeys.EMBA_VEX)
        ctx.add_artifact(RunKeys.EMBA_VEX, "sbom", emba_vex_path)
        comps, vulns, finds = parse_cyclonedx_vex(emba_vex_path)
        ctx.raw_components.extend([replace(c, run_key=RunKeys.EMBA_VEX) for c in comps])
        ctx.vulnerabilities.extend(vulns)
        ctx.sca_findings.extend([replace(f, run_key=RunKeys.EMBA_VEX) for f in finds])
    else:
        logger.info("Missing EMBA VEX SBOM")

    f50_candidates = [
        ctx.results_dir / "emba" / "f50_base_aggregator.csv",
        ctx.results_dir / "emba" / "csv_logs" / "f50_base_aggregator.csv",
        ctx.results_dir / "emba" / "f50_base_aggregator.txt",
    ]
    f50_path = next((candidate for candidate in f50_candidates if candidate.exists()), None)
    if f50_path:
        ctx.ensure_tool(RunKeys.EMBA_F50)
        ctx.add_artifact(RunKeys.EMBA_F50, "text_report", f50_path)
        f50_data = parse_f50_aggregator(f50_path)
        firmware_artifact = _find_firmware_artifact(ctx.results_dir)
        if firmware_artifact:
            cve_binary_tool_used = (
                f50_data.cve_binary_tool_used
                if f50_data and f50_data.cve_binary_tool_used is not None
                else _infer_cve_binary_tool_used(ctx.results_dir, emba_vex_path)
            )
            sbom_generated = bool(
                (f50_data.sbom_generated if f50_data and f50_data.sbom_generated is not None else False)
                or emba_sbom_path.exists()
                or emba_vex_path.exists()
            )
            ctx.add_artifact(
                RunKeys.EMBA_F50,
                _artifact_type_for_firmware(firmware_artifact),
                firmware_artifact,
            )
            ctx.firmware_summary = NormalizedFirmwareSummary(
                tool_name="emba",
                run_key=RunKeys.EMBA_F50,
                firmware_artifact_path=str(firmware_artifact),
                target_type=_target_type_for_firmware(firmware_artifact),
                modules_executed=f50_data.modules_executed if f50_data else None,
                findings_count=f50_data.findings_count if f50_data else None,
                cve_binary_tool_used=bool(cve_binary_tool_used),
                sbom_generated=bool(sbom_generated),
            )
        else:
            logger.warning("EMBA summary found but firmware artifact not detected")
    else:
        logger.info("Missing EMBA f50 aggregator")


def _parse_hardening(ctx: ParseContext) -> None:
    checksec_path = ctx.results_dir / "hardening" / "checksec.json"
    if checksec_path.exists():
        ctx.ensure_tool(RunKeys.CHECKSEC)
        ctx.add_artifact(RunKeys.CHECKSEC, "json", checksec_path)
        parsed_hardening = parse_checksec(checksec_path)
        for entry in parsed_hardening:
            resolved_binary = _resolve_binary_path(ctx.results_dir, entry.binary_path)
            updated = replace(
                entry,
                binary_path=str(resolved_binary),
                artifact_path=str(resolved_binary),
                run_key=RunKeys.CHECKSEC,
            )
            ctx.hardening_results.append(updated)
            if resolved_binary.exists():
                ctx.add_artifact(RunKeys.CHECKSEC, "binary", resolved_binary)
            else:
                logger.warning("Binary not found for hardening: %s", resolved_binary)
    else:
        logger.info("Missing checksec JSON")


def _parse_fuzzing(ctx: ParseContext) -> None:
    fuzzing_root = ctx.results_dir / "fuzzing" / "libfuzzer"
    parsed_fuzzing_results, parsed_crashes = parse_libfuzzer(fuzzing_root)
    if parsed_fuzzing_results:
        ctx.ensure_tool(RunKeys.LIBFUZZER)
        sanitizers = detect_libfuzzer_sanitizers(fuzzing_root)
        if sanitizers:
            ctx.append_command_summary_detail(
                RunKeys.LIBFUZZER,
                f"sanitizers={','.join(sanitizers)}",
            )
        ctx.fuzzing_results.extend([replace(r, run_key=RunKeys.LIBFUZZER) for r in parsed_fuzzing_results])
        ctx.fuzzing_crashes.extend(parsed_crashes)
        for harness in fuzzing_root.iterdir() if fuzzing_root.exists() else []:
            if not harness.is_dir():
                continue
            run_log = harness / "run.log"
            if run_log.exists():
                ctx.add_artifact(RunKeys.LIBFUZZER, "log", run_log)
            metadata = harness / "metadata.txt"
            if metadata.exists():
                ctx.add_artifact(RunKeys.LIBFUZZER, "text_report", metadata)
            exit_code = harness / "exit_code.txt"
            if exit_code.exists():
                ctx.add_artifact(RunKeys.LIBFUZZER, "text_report", exit_code)
    else:
        logger.info("No libFuzzer results found")


def build_summary(parsed: ParsedResults, components: NormalizedComponentSet) -> IngestSummary:
    """Construye el resumen operativo de una ingesta ya parseada.

    Args:
        parsed: Resultados brutos normalizados por los parsers.
        components: Componentes consolidados tras deduplicación.

    Returns:
        Métricas agregadas usadas por CLI, logs y comprobaciones smoke.
    """
    return IngestSummary(
        artifacts_detected=len(parsed.artifacts),
        components_detected=len(components.components),
        vulnerabilities_detected=len({f"{v.source}|{v.vulnerability_id}" for v in parsed.vulnerabilities}),
        sca_findings_detected=len(parsed.sca_findings),
        sast_findings_detected=len(parsed.sast_findings),
        compliance_findings_detected=len(parsed.compliance_findings),
        secret_findings_detected=len(parsed.secret_findings),
        fuzzing_results_detected=len(parsed.fuzzing_results),
        fuzzing_crashes_detected=len(parsed.fuzzing_crashes),
        hardening_results_detected=len(parsed.hardening_results),
        firmware_summary_detected=1 if parsed.firmware_summary else 0,
    )


def log_summary(summary: IngestSummary) -> None:
    logger.info("artifacts_detected=%s", summary.artifacts_detected)
    logger.info("components_detected=%s", summary.components_detected)
    logger.info("vulnerabilities_detected=%s", summary.vulnerabilities_detected)
    logger.info("sca_findings_detected=%s", summary.sca_findings_detected)
    logger.info("sast_findings_detected=%s", summary.sast_findings_detected)
    logger.info("compliance_findings_detected=%s", summary.compliance_findings_detected)
    logger.info("secret_findings_detected=%s", summary.secret_findings_detected)
    logger.info("fuzzing_results_detected=%s", summary.fuzzing_results_detected)
    logger.info("fuzzing_crashes_detected=%s", summary.fuzzing_crashes_detected)
    logger.info("hardening_results_detected=%s", summary.hardening_results_detected)
    logger.info("firmware_summary_detected=%s", summary.firmware_summary_detected)


def _dedupe_artifacts(artifacts: list[ArtifactSpec]) -> list[ArtifactSpec]:
    seen = set()
    deduped = []
    for artifact in artifacts:
        key = (artifact.run_key, artifact.path)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(artifact)
    return deduped


def _find_firmware_artifact(results_dir: Path) -> Optional[Path]:
    firmware_dir = results_dir / "firmware"
    firmware_candidates = _collect_firmware_candidates(firmware_dir)
    if firmware_candidates:
        if len(firmware_candidates) > 1:
            logger.warning("Multiple firmware artifacts found, selecting largest by size")
        return max(firmware_candidates, key=lambda path: path.stat().st_size)

    build_dirs = [results_dir / "build" / "src", results_dir / "build"]
    build_candidates: list[Path] = []
    for build_dir in build_dirs:
        if build_dir.exists() and build_dir.is_dir():
            build_candidates.extend([path for path in build_dir.iterdir() if path.is_file()])
    if not build_candidates:
        return None
    if len(build_candidates) == 1:
        return build_candidates[0]

    logger.warning("Multiple build artifacts found, selecting largest by size")
    return max(build_candidates, key=lambda path: path.stat().st_size)


def _artifact_type_for_firmware(path: Path) -> str:
    suffix = "".join(path.suffixes).lower()
    if suffix in {".tar", ".tar.gz", ".tgz", ".img"}:
        return "firmware_archive"
    return "binary"


def _target_type_for_firmware(path: Path) -> str:
    suffix = "".join(path.suffixes).lower()
    if suffix in {".tar", ".tar.gz", ".tgz"}:
        return "rootfs_tar"
    if suffix in {".img"}:
        return "firmware_image"
    return "elf_binary"


def _infer_cve_binary_tool_used(results_dir: Path, emba_vex_path: Path) -> bool:
    """
    Infer whether EMBA incorporated CVE-Binary-Tool evidence.

    The f50 aggregator does not always expose this value as an explicit boolean.
    In this pipeline, the EMBA CycloneDX VEX SBOM is the source used for firmware CVEs.
    If it exists, or if EMBA f17 CVE-Binary-Tool artifacts exist, we treat the capability
    as used.
    """
    emba_dir = results_dir / "emba"
    evidence_paths = [
        emba_vex_path,
        emba_dir / "f17_cve_bin_tool",
        emba_dir / "f17_cve_bin_tool.txt",
        emba_dir / "html-report" / "f17_cve_bin_tool",
        emba_dir / "html-report" / "f17_cve_bin_tool" / "res",
    ]
    return any(path.exists() for path in evidence_paths)


def _collect_firmware_candidates(firmware_dir: Path) -> list[Path]:
    if not firmware_dir.exists() or not firmware_dir.is_dir():
        return []
    candidates = [path for path in firmware_dir.iterdir() if path.is_file()]
    if not candidates:
        return []
    preferred = [
        path
        for path in candidates
        if "".join(path.suffixes).lower() in {".tar", ".tar.gz", ".tgz", ".img"}
    ]
    return preferred or candidates


def _resolve_binary_path(results_dir: Path, binary_path: str) -> Path:
    resolved = resolve_path(results_dir, binary_path)
    if resolved.exists():
        return resolved
    normalized = binary_path.replace("\\", "/")
    if "/" in normalized:
        fallback = results_dir / "build" / Path(normalized).name
        if fallback.exists():
            return fallback
    return resolved


def _resolve_product_impact(component: NormalizedComponent) -> bool:
    return resolve_product_impact(component)


def _preferred_sources_for_finding(finding: NormalizedScaFinding) -> list[str]:
    return preferred_sources_for_finding(finding)


def _select_evidence_id(
    component_key: str,
    preferred_sources: list[str],
    component_evidence_index: dict[str, list[dict[str, str | None]]],
    evidence_ids: dict[str, str],
    fallback_raw_id: str | None,
) -> str | None:
    return select_evidence_id(
        component_key=component_key,
        preferred_sources=preferred_sources,
        component_evidence_index=component_evidence_index,
        evidence_ids=evidence_ids,
        fallback_raw_id=fallback_raw_id,
    )


def _resolve_vulnerability_bundle(results_dir: Path) -> Optional[VulnerabilityBundleSpec]:
    bundle_metadata.LEGACY_BUNDLE_MANIFEST_PATHS = LEGACY_BUNDLE_MANIFEST_PATHS
    return resolve_vulnerability_bundle(results_dir)
