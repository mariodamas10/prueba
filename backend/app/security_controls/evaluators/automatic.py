from __future__ import annotations

from datetime import timedelta
from decimal import Decimal
from typing import Iterable

from sqlalchemy.orm import Session

from app.db.models import (
    FuzzingResult,
    HardeningResult,
    SastFinding,
    ScaFinding,
    ToolRun,
)
from app.security_controls.catalog import ControlStatus
from app.security_controls.evaluators.base import ControlEvaluationResult
from app.security_controls.evaluators.evidence import SecurityControlEvidenceStore, as_utc


OPEN_FINDING_STATUSES = {"new", "unreviewed", "confirmed"}
HIGH_RISK_SEVERITIES = {"critical", "high"}
WARNING_EXECUTION_STATUSES = {"unstable", "failed", "timeout", "canceled"}
RECENT_MONITORING_WINDOW = timedelta(days=30)
REVIEW_SLA = timedelta(days=7)


class _Evaluator:
    control_id: str

    def __init__(self, store: SecurityControlEvidenceStore) -> None:
        self.store = store

    def result(self, status: ControlStatus, rationale: str) -> ControlEvaluationResult:
        return ControlEvaluationResult(
            control_id=self.control_id,
            status=status,
            source="automatic",
            rationale=rationale,
        )


class SecretPipelineEvaluator(_Evaluator):
    control_id = "CTL-SEC-02"

    def evaluate(self) -> ControlEvaluationResult:
        runs = self.store.tool_runs_matching("gitleaks")
        successful = [run for run in runs if run.status == "success"]
        if successful:
            findings = len(self.store.secret_findings)
            return self.result("fulfilled", f"Gitleaks ejecutado correctamente; {findings} secretos registrados.")
        if runs:
            statuses = ", ".join(sorted({run.status for run in runs}))
            return self.result("partial", f"Gitleaks se ejecutó con estado no limpio: {statuses}.")
        return self.result("not_fulfilled", "No existe ejecución de Gitleaks para esta ejecución.")


class SastExecutionEvaluator(_Evaluator):
    control_id = "CTL-SAST-01"

    def evaluate(self) -> ControlEvaluationResult:
        successful_families = _successful_tool_families(
            self.store.tool_runs,
            {"CodeQL": ("codeql",), "Coverity": ("coverity",)},
        )
        if len(successful_families) >= 2:
            return self.result("fulfilled", f"SAST ejecutado correctamente con {', '.join(successful_families)}.")
        if len(successful_families) == 1:
            return self.result("partial", f"SAST ejecutado solo con {successful_families[0]}.")
        if self.store.tool_runs_matching("codeql", "coverity"):
            return self.result("partial", "Hay ejecuciones SAST, pero ninguna terminó correctamente.")
        return self.result("not_fulfilled", "No hay ejecución SAST válida en pipeline.")


class SastRiskEvaluator(_Evaluator):
    control_id = "CTL-SAST-02"

    def evaluate(self) -> ControlEvaluationResult:
        open_findings = [
            finding
            for finding in self.store.sast_findings
            if finding.status in OPEN_FINDING_STATUSES and _sast_severity(finding) in HIGH_RISK_SEVERITIES
        ]
        critical = sum(1 for finding in open_findings if _sast_severity(finding) == "critical")
        high = sum(1 for finding in open_findings if _sast_severity(finding) == "high")
        rationale = f"{critical} críticos y {high} altos SAST abiertos."
        if critical == 0 and high <= 3:
            return self.result("fulfilled", rationale)
        if critical <= 1 and high <= 8:
            return self.result("partial", rationale)
        return self.result("not_fulfilled", rationale)


class SastReviewSlaEvaluator(_Evaluator):
    control_id = "CTL-SAST-03"

    def evaluate(self) -> ControlEvaluationResult:
        candidates = [
            finding
            for finding in self.store.sast_findings
            if finding.status in {"new", "unreviewed"} and _sast_severity(finding) in HIGH_RISK_SEVERITIES
        ]
        overdue = _overdue_findings(
            candidates,
            self.store.first_seen_sast([finding.fingerprint for finding in candidates if finding.fingerprint]),
            self.store.reference_time,
        )
        if overdue:
            return self.result("not_fulfilled", f"{len(overdue)} hallazgos SAST críticos/altos superan 7 días sin revisión.")
        if candidates:
            return self.result("partial", f"{len(candidates)} hallazgos SAST críticos/altos siguen pendientes dentro del SLA.")
        return self.result("fulfilled", "No hay hallazgos SAST críticos/altos nuevos o sin revisar.")


class SbomGeneratedEvaluator(_Evaluator):
    control_id = "CTL-SBOM-01"

    def evaluate(self) -> ControlEvaluationResult:
        sboms = _sbom_artifacts(self.store)
        components = self.store.product_components
        if sboms and components:
            return self.result("fulfilled", f"{len(sboms)} SBOM archivados y {len(components)} componentes normalizados.")
        if sboms or components:
            return self.result("partial", f"SBOM={len(sboms)}; componentes normalizados={len(components)}.")
        return self.result("not_fulfilled", "No hay SBOM archivado ni inventario normalizado para esta ejecución.")


class SbomFormatEvaluator(_Evaluator):
    control_id = "CTL-SBOM-02"

    def evaluate(self) -> ControlEvaluationResult:
        sboms = _sbom_artifacts(self.store)
        standard = [
            artifact
            for artifact in sboms
            if _contains_any(f"{artifact.logical_name} {artifact.storage_uri}", ("cyclonedx", "spdx", "cdx"))
        ]
        if standard and self.store.component_source_types:
            return self.result("fulfilled", f"SBOM estándar detectado y parseado: {len(standard)} artefactos.")
        if sboms:
            return self.result("partial", "Existe SBOM, pero el formato o el parseo no quedan plenamente acreditados.")
        return self.result("not_fulfilled", "No hay SBOM estándar procesable.")


class ScaExecutionEvaluator(_Evaluator):
    control_id = "CTL-SCA-01"

    def evaluate(self) -> ControlEvaluationResult:
        runs = self.store.successful_tool_runs_matching("grype", "owasp", "emba")
        sources = {
            source
            for source in self.store.component_source_types
            if source in {"syft_sbom", "emba_sbom", "manual_manifest"}
        }
        if runs and len(sources) >= 2:
            return self.result("fulfilled", f"SCA ejecutado con {len(runs)} runs válidos y {len(sources)} fuentes de inventario.")
        if runs or sources:
            return self.result("partial", f"Cobertura SCA parcial: {len(runs)} runs válidos, {len(sources)} fuentes.")
        return self.result("not_fulfilled", "No hay análisis SCA válido para esta ejecución.")


class FuzzingSurfaceEvaluator(_Evaluator):
    control_id = "CTL-FUZ-01"

    def evaluate(self) -> ControlEvaluationResult:
        evidence = self.store.fuzzing_evidence
        if not evidence:
            return self.result("not_fulfilled", "No hay resultados de fuzzing para esta ejecución.")
        successful = [item for item in evidence if item.result.status == "success" or item.tool_run.status == "success"]
        if successful:
            harnesses = {item.result.harness_name for item in successful}
            return self.result("fulfilled", f"Fuzzing ejecutado en {len(harnesses)} harnesses.")
        return self.result("partial", "Hay resultados de fuzzing, pero sin finalización correcta.")


class FuzzingSanitizersEvaluator(_Evaluator):
    control_id = "CTL-FUZ-02"

    def evaluate(self) -> ControlEvaluationResult:
        runs = self.store.tool_runs_matching("fuzz", "libfuzzer")
        commands = " ".join(run.command_summary or "" for run in runs).lower()
        has_asan = "asan" in commands or "addresssanitizer" in commands
        has_ubsan = "ubsan" in commands or "undefined" in commands
        if has_asan and has_ubsan:
            return self.result("fulfilled", "Los comandos de fuzzing evidencian ASan y UBSan.")
        if has_asan or has_ubsan:
            return self.result("partial", "Solo se evidencia un sanitizer en los comandos de fuzzing.")
        if self.store.fuzzing_evidence:
            return self.result("partial", "Hay fuzzing, pero no se persiste evidencia explícita de sanitizers.")
        return self.result("not_fulfilled", "No hay fuzzing ni evidencia de sanitizers.")


class FuzzingDurationEvaluator(_Evaluator):
    control_id = "CTL-FUZ-03"

    def evaluate(self) -> ControlEvaluationResult:
        durations = [_duration_seconds(item.result, item.tool_run) for item in self.store.fuzzing_evidence]
        durations = [duration for duration in durations if duration is not None]
        if not durations:
            return self.result("not_fulfilled", "No hay duración calculable de campañas de fuzzing.")
        minimum = min(durations)
        if minimum >= 600:
            return self.result("fulfilled", f"Duración mínima de fuzzing: {round(minimum)} s.")
        if minimum >= 60:
            return self.result("partial", f"Duración mínima de fuzzing como smoke test: {round(minimum)} s.")
        return self.result("not_fulfilled", f"Duración mínima de fuzzing insuficiente: {round(minimum)} s.")


class FuzzingCorpusEvaluator(_Evaluator):
    control_id = "CTL-FUZ-05"

    def evaluate(self) -> ControlEvaluationResult:
        results = [item.result for item in self.store.fuzzing_evidence]
        if not results:
            return self.result("not_fulfilled", "No hay resultados de fuzzing para verificar corpus.")
        if all(result.persistent_corpus_used and result.persistent_synced for result in results):
            return self.result("fulfilled", f"Corpus persistente usado y sincronizado en {len(results)} harnesses.")
        if any(result.persistent_corpus_used or result.persistent_synced for result in results):
            return self.result("partial", "El corpus persistente se usa o sincroniza solo parcialmente.")
        return self.result("not_fulfilled", "Las campañas parten únicamente del corpus semilla.")


class HardeningEvaluator(_Evaluator):
    control_id = "CTL-HAR-01"

    def evaluate(self) -> ControlEvaluationResult:
        results = self.store.hardening_results
        if not results:
            return self.result("not_fulfilled", "No hay resultados de hardening/checksec.")
        failures = [result for result in results if not result.passed]
        critical_failures = [result for result in failures if _has_critical_hardening_gap(result)]
        if not failures:
            return self.result("fulfilled", f"{len(results)} binarios superan la política de hardening.")
        if not critical_failures:
            return self.result("partial", f"{len(failures)} binarios tienen carencias no críticas.")
        return self.result("not_fulfilled", f"{len(critical_failures)} binarios tienen carencias críticas de hardening.")


class MonitoringExecutionEvaluator(_Evaluator):
    control_id = "CTL-MON-01"

    def evaluate(self) -> ControlEvaluationResult:
        latest = self.store.latest_offline_reanalysis
        if latest is None:
            return self.result("not_fulfilled", "No hay reevaluaciones offline registradas para el proyecto.")
        age = self.store.reference_time - as_utc(latest.started_at)
        if latest.status == "success" and age <= RECENT_MONITORING_WINDOW:
            return self.result("fulfilled", f"Última reevaluación correcta hace {age.days} días.")
        if latest.status in WARNING_EXECUTION_STATUSES or age > RECENT_MONITORING_WINDOW:
            return self.result("partial", f"Última reevaluación: estado={latest.status}, antigüedad={age.days} días.")
        return self.result("partial", f"Reevaluación registrada con estado {latest.status}.")


class VulnerabilityBundleEvaluator(_Evaluator):
    control_id = "CTL-MON-02"

    def evaluate(self) -> ControlEvaluationResult:
        bundle = self.store.vulnerability_bundle
        if bundle is None:
            return self.result("not_fulfilled", "La ejecución no referencia un bundle de vulnerabilidades.")
        valid_until = getattr(bundle, "valid_until", None)
        signature_verified = bool(getattr(bundle, "signature_verified", False))
        sha256 = getattr(bundle, "sha256", None)
        is_current = valid_until is not None and as_utc(valid_until) >= self.store.reference_time
        if is_current and signature_verified and sha256:
            return self.result("fulfilled", "Bundle vigente, con hash y firma verificada.")
        if is_current and sha256:
            return self.result("partial", "Bundle vigente, pero sin verificación criptográfica completa.")
        return self.result("not_fulfilled", "Bundle ausente, caducado o no verificable.")


class MonitoringAlertsEvaluator(_Evaluator):
    control_id = "CTL-MON-04"

    def evaluate(self) -> ControlEvaluationResult:
        candidates = [
            finding
            for finding in self.store.sca_findings
            if finding.product_impact
            and finding.status in {"new", "unreviewed"}
            and finding.reported_severity in HIGH_RISK_SEVERITIES
        ]
        overdue = _overdue_findings(
            candidates,
            self.store.first_seen_sca([finding.fingerprint for finding in candidates if finding.fingerprint]),
            self.store.reference_time,
        )
        if overdue:
            return self.result("not_fulfilled", f"{len(overdue)} alertas críticas/altas superan 7 días sin revisión.")
        if candidates:
            return self.result("partial", f"{len(candidates)} alertas críticas/altas pendientes dentro del SLA.")
        return self.result("fulfilled", "No hay alertas críticas/altas nuevas o sin revisar.")


EVALUATOR_CLASSES = (
    SecretPipelineEvaluator,
    SastExecutionEvaluator,
    SastRiskEvaluator,
    SastReviewSlaEvaluator,
    SbomGeneratedEvaluator,
    SbomFormatEvaluator,
    ScaExecutionEvaluator,
    FuzzingSurfaceEvaluator,
    FuzzingSanitizersEvaluator,
    FuzzingDurationEvaluator,
    FuzzingCorpusEvaluator,
    HardeningEvaluator,
    MonitoringExecutionEvaluator,
    VulnerabilityBundleEvaluator,
    MonitoringAlertsEvaluator,
)


def evaluate_automatic_controls(db: Session, execution: dict) -> list[ControlEvaluationResult]:
    store = SecurityControlEvidenceStore(db, execution)
    return [evaluator_class(store).evaluate() for evaluator_class in EVALUATOR_CLASSES]


def _successful_tool_families(tool_runs: Iterable[ToolRun], families: dict[str, tuple[str, ...]]) -> list[str]:
    successful: list[str] = []
    for label, needles in families.items():
        if any(tool_run.status == "success" and _contains_any(tool_run.tool_name, needles) for tool_run in tool_runs):
            successful.append(label)
    return successful


def _sbom_artifacts(store: SecurityControlEvidenceStore):
    return [
        artifact
        for artifact in store.artifacts
        if artifact.artifact_type == "sbom"
        or _contains_any(f"{artifact.logical_name} {artifact.storage_uri}", ("sbom", "cyclonedx", "spdx", "cdx"))
    ]


def _contains_any(value: str, needles: tuple[str, ...]) -> bool:
    lowered = value.lower()
    return any(needle in lowered for needle in needles)


def _sast_severity(finding: SastFinding) -> str:
    if finding.severity in HIGH_RISK_SEVERITIES:
        return finding.severity
    score = float(finding.security_severity or 0)
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    return finding.severity


def _overdue_findings(findings: list[SastFinding] | list[ScaFinding], first_seen: dict[str, object], reference_time):
    overdue = []
    for finding in findings:
        observed_at = first_seen.get(finding.fingerprint or "") or reference_time
        if reference_time - as_utc(observed_at) > REVIEW_SLA:
            overdue.append(finding)
    return overdue


def _duration_seconds(result: FuzzingResult, tool_run: ToolRun) -> float | None:
    if tool_run.started_at and tool_run.finished_at:
        return max(0.0, (as_utc(tool_run.finished_at) - as_utc(tool_run.started_at)).total_seconds())
    if result.execs_per_sec and Decimal(result.execs_per_sec) > 0:
        return float(Decimal(result.execs_total) / Decimal(result.execs_per_sec))
    return None


def _has_critical_hardening_gap(result: HardeningResult) -> bool:
    return (
        not result.nx
        or not result.pie
        or result.relro.lower() != "full"
        or not result.canary
    )
