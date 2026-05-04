from __future__ import annotations

import logging
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .config import IngestConfig
from .db import Database
from .filesystem import file_info, resolve_path
from .models import (
    ArtifactSpec,
    IngestSummary,
    NormalizedComplianceFinding,
    NormalizedComponentSet,
    NormalizedFuzzingCrash,
    NormalizedFuzzingResult,
    NormalizedFirmwareSummary,
    NormalizedHardeningResult,
    NormalizedScaFinding,
    NormalizedSecretFinding,
    NormalizedSastFinding,
    NormalizedVulnerability,
    ParsedResults,
    RawComponent,
    ToolRunPlan,
)
from .normalize import normalize_components
from .parsers.checksec import parse_checksec
from .parsers.coverity import parse_coverity_compliance, parse_coverity_sast
from .parsers.cyclonedx import parse_cyclonedx_components
from .parsers.cyclonedx_vex import parse_cyclonedx_vex
from .parsers.emba import parse_f50_aggregator
from .parsers.fuzzing import parse_libfuzzer
from .parsers.gitleaks import parse_gitleaks
from .parsers.grype import parse_grype
from .parsers.owaspdc import parse_owasp_dependency_check
from .parsers.sarif_codeql import parse_sarif_codeql
from .loaders.artifact_loader import register_artifact
from .loaders.component_loader import insert_component_source_evidence, upsert_product_component
from .loaders.compliance_loader import insert_compliance_finding
from .loaders.execution_loader import (
    create_analysis_execution,
    create_tool_run,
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

logger = logging.getLogger(__name__)


def ingest(config: IngestConfig) -> IngestSummary:
    config.validate()

    parsed = parse_results(config.results_dir)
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
            project_id = get_or_create_project(
                cursor,
                name=config.project_name,
                repo_url=config.repo_url,
                language=config.language,
                platform_type=config.platform_type,
                description=None,
            )

            execution_id = create_analysis_execution(
                cursor,
                project_id=project_id,
                execution_type=config.execution_type,
                pipeline_id=config.pipeline_id,
                build_number=config.build_number,
                branch=config.branch,
                commit_sha=config.commit_sha,
                status="running",
                trigger_type=config.trigger_type,
                notes=None,
                started_at=now,
            )

            tool_run_ids: dict[str, str] = {}
            for plan in parsed.tool_runs:
                tool_run_ids[plan.run_key] = create_tool_run(
                    cursor,
                    execution_id=execution_id,
                    tool_name=plan.tool_name,
                    tool_version=plan.tool_version,
                    started_at=plan.started_at,
                    finished_at=plan.finished_at,
                    duration_sec=plan.duration_sec,
                    exit_code=plan.exit_code,
                    status=plan.status,
                    config_hash=plan.config_hash,
                    command_summary=plan.command_summary,
                )

            artifact_ids: dict[str, str] = {}
            for artifact in parsed.artifacts:
                tool_run_id = tool_run_ids.get(artifact.run_key)
                if not tool_run_id:
                    logger.warning("Skipping artifact without tool_run: %s", artifact.path)
                    continue
                sha256, size_bytes = file_info(Path(artifact.path))
                artifact_id = register_artifact(
                    cursor,
                    tool_run_id=tool_run_id,
                    artifact_type=artifact.artifact_type,
                    logical_name=artifact.logical_name,
                    storage_uri=artifact.path,
                    sha256=sha256,
                    size_bytes=size_bytes,
                )
                artifact_ids[artifact.path] = artifact_id

            component_ids: dict[str, str] = {}
            evidence_ids: dict[str, str] = {}
            for component in normalized_components.components.values():
                component_id = upsert_product_component(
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
                    artifact_id = (
                        artifact_ids.get(evidence.artifact_path)
                        if evidence.artifact_path
                        else None
                    )
                    evidence_id = insert_component_source_evidence(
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

            vulnerability_ids: dict[str, str] = {}
            for vuln in parsed.vulnerabilities:
                key = f"{vuln.source}|{vuln.vulnerability_id}"
                if key in vulnerability_ids:
                    continue
                vuln_id = upsert_vulnerability(
                    cursor,
                    vulnerability_id=vuln.vulnerability_id,
                    source=vuln.source,
                    title=vuln.title,
                    description=vuln.description,
                    base_severity=vuln.base_severity,
                    cvss_score=vuln.cvss_score,
                    cwe_ids=vuln.cwe_ids,
                )
                vulnerability_ids[key] = vuln_id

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

                product_impact = (
                    component.component_role != "sca_validation_fixture"
                    and component.included_in_product_build
                )
                source_evidence_id = (
                    evidence_ids.get(finding.source_evidence_raw_id)
                    if finding.source_evidence_raw_id
                    else None
                )

                insert_sca_finding(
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
                    evidence=finding.evidence,
                )

            for finding in parsed.sast_findings:
                tool_run_id = tool_run_ids.get(finding.run_key or finding.tool_name)
                if not tool_run_id:
                    logger.warning("Skipping SAST finding without tool_run: %s", finding.tool_name)
                    continue
                finding_id = insert_sast_finding(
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
                )
                for location in finding.locations:
                    insert_sast_location(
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

            for finding in parsed.compliance_findings:
                tool_run_id = tool_run_ids.get(finding.run_key or finding.tool_name)
                if not tool_run_id:
                    logger.warning("Skipping compliance finding without tool_run: %s", finding.tool_name)
                    continue
                insert_compliance_finding(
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

            for finding in parsed.secret_findings:
                tool_run_id = tool_run_ids.get(finding.run_key or finding.tool_name)
                if not tool_run_id:
                    logger.warning("Skipping secret finding without tool_run: %s", finding.tool_name)
                    continue
                insert_secret_finding(
                    cursor,
                    tool_run_id=tool_run_id,
                    detector=finding.detector,
                    rule_id=finding.rule_id,
                    description=finding.description,
                    file_path=finding.file_path,
                    start_line=finding.start_line,
                    end_line=finding.end_line,
                    redaction_state=finding.redaction_state,
                )

            fuzzing_result_ids: dict[str, str] = {}
            for result in parsed.fuzzing_results:
                tool_run_id = tool_run_ids.get(result.run_key or result.tool_name)
                if not tool_run_id:
                    logger.warning("Skipping fuzzing result without tool_run: %s", result.tool_name)
                    continue
                fuzzing_result_ids[result.harness_name] = insert_fuzzing_result(
                    cursor,
                    tool_run_id=tool_run_id,
                    harness_name=result.harness_name,
                    corpus_count=result.corpus_count,
                    execs_total=result.execs_total,
                    execs_per_sec=result.execs_per_sec,
                    coverage_units=result.coverage_units,
                    peak_rss_mb=result.peak_rss_mb,
                    status=result.status,
                )

            for crash in parsed.fuzzing_crashes:
                result_id = fuzzing_result_ids.get(crash.harness_name)
                if not result_id:
                    continue
                insert_fuzzing_crash(
                    cursor,
                    fuzzing_result_id=result_id,
                    crash_type=crash.crash_type,
                    signal=crash.signal,
                    sanitizer=crash.sanitizer,
                    stacktrace_hash=crash.stacktrace_hash,
                )

            for result in parsed.hardening_results:
                tool_run_id = tool_run_ids.get(result.run_key or result.tool_name)
                if not tool_run_id:
                    logger.warning("Skipping hardening result without tool_run: %s", result.tool_name)
                    continue
                artifact_id = artifact_ids.get(result.artifact_path or result.binary_path)
                if not artifact_id:
                    logger.warning("Skipping hardening result without artifact: %s", result.binary_path)
                    continue
                insert_hardening_result(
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

            if parsed.firmware_summary:
                summary = parsed.firmware_summary
                tool_run_id = tool_run_ids.get(summary.run_key or summary.tool_name)
                artifact_id = artifact_ids.get(summary.firmware_artifact_path)
                if tool_run_id and artifact_id:
                    insert_firmware_analysis_result(
                        cursor,
                        tool_run_id=tool_run_id,
                        firmware_artifact_id=artifact_id,
                        target_type=summary.target_type,
                        modules_executed=summary.modules_executed,
                        findings_count=summary.findings_count,
                        cve_binary_tool_used=summary.cve_binary_tool_used,
                        sbom_generated=summary.sbom_generated,
                    )
                else:
                    logger.warning("Skipping firmware summary without tool_run or artifact")

            update_analysis_execution_status(
                cursor,
                execution_id=execution_id,
                status="success",
                finished_at=datetime.now(timezone.utc),
                notes=None,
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


@dataclass
class ParseContext:
    results_dir: Path
    tool_runs: dict[str, ToolRunPlan]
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
        if run_key not in self.tool_runs:
            now = datetime.now(timezone.utc)
            self.tool_runs[run_key] = ToolRunPlan(
                run_key=run_key,
                tool_name=tool_name or run_key,
                tool_version="unknown",
                status="success",
                started_at=now,
                finished_at=now,
            )

    def add_artifact(self, run_key: str, artifact_type: str, path: Path) -> None:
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


def parse_results(results_dir: Path) -> ParsedResults:
    ctx = ParseContext(
        results_dir=results_dir,
        tool_runs={},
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

    _parse_sast(ctx)
    _parse_compliance(ctx)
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


def _parse_sast(ctx: ParseContext) -> None:
    codeql_path = ctx.results_dir / "sast" / "codeql.sarif"
    if codeql_path.exists():
        ctx.ensure_tool("codeql", "codeql")
        ctx.add_artifact("codeql", "sarif", codeql_path)
        ctx.sast_findings.extend(
            [replace(f, run_key="codeql") for f in parse_sarif_codeql(codeql_path, tool_name="codeql")]
        )
    else:
        logger.info("Missing CodeQL SARIF")

    coverity_sast_path = ctx.results_dir / "sast" / "coverity-standard.json"
    if coverity_sast_path.exists():
        ctx.ensure_tool("coverity/sast", "coverity")
        ctx.add_artifact("coverity/sast", "json", coverity_sast_path)
        ctx.sast_findings.extend(
            [
                replace(f, run_key="coverity/sast")
                for f in parse_coverity_sast(coverity_sast_path, tool_name="coverity")
            ]
        )
    else:
        logger.info("Missing Coverity SAST JSON")


def _parse_compliance(ctx: ParseContext) -> None:
    cert_path = ctx.results_dir / "compliance" / "coverity-cert.json"
    if cert_path.exists():
        ctx.ensure_tool("coverity/compliance/cert", "coverity")
        ctx.add_artifact("coverity/compliance/cert", "json", cert_path)
        ctx.compliance_findings.extend(
            [
                replace(f, run_key="coverity/compliance/cert")
                for f in parse_coverity_compliance(
                    cert_path, standard="CERT_C", tool_name="coverity"
                )
            ]
        )
    else:
        logger.info("Missing Coverity CERT JSON")

    misra_path = ctx.results_dir / "compliance" / "coverity-misra.json"
    if misra_path.exists():
        ctx.ensure_tool("coverity/compliance/misra", "coverity")
        ctx.add_artifact("coverity/compliance/misra", "json", misra_path)
        ctx.compliance_findings.extend(
            [
                replace(f, run_key="coverity/compliance/misra")
                for f in parse_coverity_compliance(
                    misra_path, standard="MISRA_C_2012", tool_name="coverity"
                )
            ]
        )
    else:
        logger.info("Missing Coverity MISRA JSON")


def _parse_secrets(ctx: ParseContext) -> None:
    gitleaks_path = ctx.results_dir / "sast" / "gitleaks.json"
    if gitleaks_path.exists():
        ctx.ensure_tool("gitleaks", "gitleaks")
        ctx.add_artifact("gitleaks", "json", gitleaks_path)
        ctx.secret_findings.extend(
            [replace(f, run_key="gitleaks") for f in parse_gitleaks(gitleaks_path, tool_name="gitleaks")]
        )
    else:
        logger.info("Missing Gitleaks JSON")


def _parse_sca(ctx: ParseContext) -> None:
    grype_source_path = ctx.results_dir / "sca" / "grype-source.json"
    if grype_source_path.exists():
        ctx.ensure_tool("grype/source", "grype")
        ctx.add_artifact("grype/source", "json", grype_source_path)
        comps, vulns, finds = parse_grype(grype_source_path, detection_phase="sbom")
        ctx.raw_components.extend([replace(c, run_key="grype/source") for c in comps])
        ctx.vulnerabilities.extend(vulns)
        ctx.sca_findings.extend([replace(f, run_key="grype/source") for f in finds])
    else:
        logger.info("Missing Grype source JSON")

    grype_vendor_path = ctx.results_dir / "sca" / "grype-vendor-manifest.json"
    if grype_vendor_path.exists():
        ctx.ensure_tool("grype/vendor", "grype")
        ctx.add_artifact("grype/vendor", "json", grype_vendor_path)
        comps, vulns, finds = parse_grype(grype_vendor_path, detection_phase="vendoring")
        ctx.raw_components.extend([replace(c, run_key="grype/vendor") for c in comps])
        ctx.vulnerabilities.extend(vulns)
        ctx.sca_findings.extend([replace(f, run_key="grype/vendor") for f in finds])
    else:
        logger.info("Missing Grype vendor JSON")

    owasp_path = ctx.results_dir / "sca" / "owaspdc.json"
    if owasp_path.exists():
        ctx.ensure_tool("owaspdc", "owaspdc")
        ctx.add_artifact("owaspdc", "json", owasp_path)
        comps, vulns, finds = parse_owasp_dependency_check(owasp_path)
        ctx.raw_components.extend([replace(c, run_key="owaspdc") for c in comps])
        ctx.vulnerabilities.extend(vulns)
        ctx.sca_findings.extend([replace(f, run_key="owaspdc") for f in finds])
    else:
        logger.info("Missing OWASP Dependency-Check JSON")


def _parse_sbom_inventory(ctx: ParseContext) -> None:
    sbom_source_path = ctx.results_dir / "sca" / "sbom-source.cyclonedx.json"
    if sbom_source_path.exists():
        ctx.ensure_tool("syft", "syft")
        ctx.add_artifact("syft", "sbom", sbom_source_path)
        comps = parse_cyclonedx_components(
            sbom_source_path,
            source_type="syft_sbom",
            tool_name="syft",
        )
        ctx.raw_components.extend([replace(c, run_key="syft") for c in comps])
    else:
        logger.info("Missing Syft SBOM")

    vendor_manifest_path = ctx.results_dir / "sca" / "vendor-manifest.cdx.json"
    if vendor_manifest_path.exists():
        ctx.ensure_tool("vendor-manifest", "vendor-manifest")
        ctx.add_artifact("vendor-manifest", "sbom", vendor_manifest_path)
        comps = parse_cyclonedx_components(
            vendor_manifest_path,
            source_type="vendor_manifest",
            tool_name="vendor-manifest",
        )
        ctx.raw_components.extend([replace(c, run_key="vendor-manifest") for c in comps])
    else:
        logger.info("Missing vendor manifest SBOM")

    emba_sbom_path = ctx.results_dir / "emba" / "SBOM" / "EMBA_cyclonedx_sbom.json"
    if emba_sbom_path.exists():
        ctx.ensure_tool("emba/sbom", "emba")
        ctx.add_artifact("emba/sbom", "sbom", emba_sbom_path)
        comps = parse_cyclonedx_components(
            emba_sbom_path,
            source_type="emba_sbom",
            tool_name="emba",
        )
        ctx.raw_components.extend([replace(c, run_key="emba/sbom") for c in comps])
    else:
        logger.info("Missing EMBA CycloneDX SBOM")


def _parse_emba(ctx: ParseContext) -> None:
    emba_vex_path = ctx.results_dir / "emba" / "SBOM" / "EMBA_cyclonedx_vex_sbom.json"
    if emba_vex_path.exists():
        ctx.ensure_tool("emba/vex", "emba")
        ctx.add_artifact("emba/vex", "sbom", emba_vex_path)
        comps, vulns, finds = parse_cyclonedx_vex(emba_vex_path)
        ctx.raw_components.extend([replace(c, run_key="emba/vex") for c in comps])
        ctx.vulnerabilities.extend(vulns)
        ctx.sca_findings.extend([replace(f, run_key="emba/vex") for f in finds])
    else:
        logger.info("Missing EMBA VEX SBOM")

    f50_csv = ctx.results_dir / "emba" / "f50_base_aggregator.csv"
    f50_txt = ctx.results_dir / "emba" / "f50_base_aggregator.txt"
    f50_path = f50_csv if f50_csv.exists() else f50_txt if f50_txt.exists() else None
    if f50_path:
        ctx.ensure_tool("emba/f50", "emba")
        ctx.add_artifact("emba/f50", "text_report", f50_path)
        f50_data = parse_f50_aggregator(f50_path)
        firmware_artifact = _find_firmware_artifact(ctx.results_dir)
        if firmware_artifact:
            emba_sbom_path = ctx.results_dir / "emba" / "SBOM" / "EMBA_cyclonedx_sbom.json"
            emba_vex_path = ctx.results_dir / "emba" / "SBOM" / "EMBA_cyclonedx_vex_sbom.json"
            sbom_generated = emba_sbom_path.exists() or emba_vex_path.exists()
            ctx.add_artifact(
                "emba/f50",
                _artifact_type_for_firmware(firmware_artifact),
                firmware_artifact,
            )
            ctx.firmware_summary = NormalizedFirmwareSummary(
                tool_name="emba",
                run_key="emba/f50",
                firmware_artifact_path=str(firmware_artifact),
                target_type=_target_type_for_firmware(firmware_artifact),
                modules_executed=f50_data.modules_executed if f50_data else None,
                findings_count=f50_data.findings_count if f50_data else None,
                cve_binary_tool_used=f50_data.cve_binary_tool_used if f50_data else False,
                sbom_generated=sbom_generated,
            )
        else:
            logger.warning("EMBA summary found but firmware artifact not detected")
    else:
        logger.info("Missing EMBA f50 aggregator")


def _parse_hardening(ctx: ParseContext) -> None:
    checksec_path = ctx.results_dir / "hardening" / "checksec.json"
    if checksec_path.exists():
        ctx.ensure_tool("checksec", "checksec")
        ctx.add_artifact("checksec", "json", checksec_path)
        parsed_hardening = parse_checksec(checksec_path)
        for entry in parsed_hardening:
            resolved_binary = resolve_path(ctx.results_dir, entry.binary_path)
            updated = replace(
                entry,
                binary_path=str(resolved_binary),
                artifact_path=str(resolved_binary),
                run_key="checksec",
            )
            ctx.hardening_results.append(updated)
            if resolved_binary.exists():
                ctx.add_artifact("checksec", "binary", resolved_binary)
            else:
                logger.warning("Binary not found for hardening: %s", resolved_binary)
    else:
        logger.info("Missing checksec JSON")


def _parse_fuzzing(ctx: ParseContext) -> None:
    fuzzing_root = ctx.results_dir / "fuzzing" / "libfuzzer"
    parsed_fuzzing_results, parsed_crashes = parse_libfuzzer(fuzzing_root)
    if parsed_fuzzing_results:
        ctx.ensure_tool("libfuzzer", "libfuzzer")
        ctx.fuzzing_results.extend([replace(r, run_key="libfuzzer") for r in parsed_fuzzing_results])
        ctx.fuzzing_crashes.extend(parsed_crashes)
        for harness in fuzzing_root.iterdir() if fuzzing_root.exists() else []:
            if not harness.is_dir():
                continue
            run_log = harness / "run.log"
            if run_log.exists():
                ctx.add_artifact("libfuzzer", "log", run_log)
            metadata = harness / "metadata.txt"
            if metadata.exists():
                ctx.add_artifact("libfuzzer", "text_report", metadata)
            exit_code = harness / "exit_code.txt"
            if exit_code.exists():
                ctx.add_artifact("libfuzzer", "text_report", exit_code)
    else:
        logger.info("No libFuzzer results found")


def build_summary(parsed: ParsedResults, components: NormalizedComponentSet) -> IngestSummary:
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


def _logical_name(root: Path, path: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return path.name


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
    build_dir = results_dir / "build" / "src"
    if not build_dir.exists() or not build_dir.is_dir():
        return None
    candidates = [path for path in build_dir.iterdir() if path.is_file()]
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]

    firmware_candidates = [
        path
        for path in candidates
        if "".join(path.suffixes).lower() in {".tar", ".tar.gz", ".tgz", ".img"}
    ]
    if firmware_candidates:
        logger.warning("Multiple firmware artifacts found, selecting largest by size")
        return max(firmware_candidates, key=lambda path: path.stat().st_size)

    logger.warning("Multiple artifacts found, selecting largest by size")
    return max(candidates, key=lambda path: path.stat().st_size)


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
