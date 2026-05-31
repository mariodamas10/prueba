from __future__ import annotations

from collections import Counter
from datetime import timedelta
from decimal import Decimal
import re
from typing import Iterable, Sequence
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session

from app.db.models import (
    ComplianceFinding,
    FuzzingResult,
    HardeningResult,
    SastFinding,
    ScaFinding,
    ToolRun,
)
from app.security_controls.catalog import ControlStatus
from app.security_controls.evaluators.base import ControlEvaluationEvidence, ControlEvaluationResult
from app.security_controls.evaluators.evidence import SecurityControlEvidenceStore, as_utc


OPEN_FINDING_STATUSES = {"new", "unreviewed", "confirmed"}
REVIEWED_STATUSES = {"false_positive", "accepted_risk", "fixed"}
HIGH_RISK_SEVERITIES = {"critical", "high"}
WARNING_EXECUTION_STATUSES = {"unstable", "failed", "timeout", "canceled"}
RECENT_MONITORING_WINDOW = timedelta(days=30)
REVIEW_SLA = timedelta(days=7)
MADRID_TZ = ZoneInfo("Europe/Madrid")


class _Evaluator:
    control_id: str
    source = "automatic"

    def __init__(self, store: SecurityControlEvidenceStore) -> None:
        self.store = store

    def result(
        self,
        status: ControlStatus,
        rationale: str,
        evidence: Sequence[ControlEvaluationEvidence] = (),
    ) -> ControlEvaluationResult:
        return ControlEvaluationResult(
            control_id=self.control_id,
            status=status,
            source=self.source,
            rationale=rationale,
            evidence=tuple(evidence),
        )

    @staticmethod
    def metric(label: str, value: object, detail: str | None = None) -> ControlEvaluationEvidence:
        return ControlEvaluationEvidence(label=label, value=str(value), detail=detail)


class _SemiautomaticEvaluator(_Evaluator):
    source = "semiautomatic"


class PreCommitSecretsEvaluator(_SemiautomaticEvaluator):
    control_id = "CTL-SEC-01"

    def evaluate(self) -> ControlEvaluationResult:
        runs = self.store.tool_runs_matching("pre-commit", "precommit")
        configs = [
            artifact
            for artifact in self.store.artifacts
            if "pre-commit" in f"{artifact.logical_name} {artifact.storage_uri}".lower()
        ]
        evidence = [
            self.metric("Runs pre-commit", len(runs)),
            self.metric("Configuraciones detectadas", len(configs)),
        ]
        if any(run.status == "success" for run in runs):
            return self.result("fulfilled", "Hook pre-commit validado por ejecución registrada.", evidence)
        if configs or runs:
            return self.result("partial", "Hook pre-commit documentado o ejecutado sin validación completa.", evidence)
        return self.result("not_fulfilled", "No hay evidencia de hook pre-commit de secretos.", evidence)


class SecretPipelineEvaluator(_Evaluator):
    control_id = "CTL-SEC-02"

    def evaluate(self) -> ControlEvaluationResult:
        runs = self.store.tool_runs_matching("gitleaks")
        successful = [run for run in runs if run.status == "success"]
        evidence = [
            self.metric("Runs Gitleaks", len(runs)),
            self.metric("Secretos persistidos", len(self.store.secret_findings)),
        ]
        if successful:
            return self.result("fulfilled", "Gitleaks se ejecutó correctamente en pipeline.", evidence)
        if runs:
            statuses = ", ".join(sorted({run.status for run in runs}))
            return self.result("partial", f"Gitleaks se ejecutó con estado no limpio: {statuses}.", evidence)
        return self.result("not_fulfilled", "No existe ejecución de Gitleaks para esta ejecución.", evidence)


class OpenSecretsEvaluator(_SemiautomaticEvaluator):
    control_id = "CTL-SEC-03"

    def evaluate(self) -> ControlEvaluationResult:
        findings = self.store.secret_findings
        statuses = _effective_statuses(self.store, "secret", findings)
        counts = Counter(statuses)
        confirmed = counts["confirmed"]
        pending = counts["new"] + counts["unreviewed"]
        evidence = [
            self.metric("Secretos confirmados abiertos", confirmed),
            self.metric("Secretos pendientes de revisión", pending),
            self.metric("Secretos revisados/cerrados", sum(counts[status] for status in REVIEWED_STATUSES)),
        ]
        if confirmed:
            return self.result("not_fulfilled", f"{confirmed} secretos confirmados siguen abiertos.", evidence)
        if pending:
            return self.result("partial", f"{pending} secretos siguen pendientes de clasificación.", evidence)
        return self.result("fulfilled", "No hay secretos reales abiertos sin justificar.", evidence)


class SastExecutionEvaluator(_Evaluator):
    control_id = "CTL-SAST-01"

    def evaluate(self) -> ControlEvaluationResult:
        successful_families = _successful_tool_families(
            self.store.tool_runs,
            {"CodeQL": ("codeql",), "Coverity": ("coverity",)},
        )
        evidence = [
            self.metric("Familias SAST correctas", ", ".join(successful_families) or "0"),
            self.metric("Hallazgos SAST persistidos", len(self.store.sast_findings)),
        ]
        if len(successful_families) >= 2:
            return self.result("fulfilled", f"SAST ejecutado correctamente con {', '.join(successful_families)}.", evidence)
        if len(successful_families) == 1:
            return self.result("partial", f"SAST ejecutado solo con {successful_families[0]}.", evidence)
        if self.store.tool_runs_matching("codeql", "coverity"):
            return self.result("partial", "Hay ejecuciones SAST, pero ninguna terminó correctamente.", evidence)
        return self.result("not_fulfilled", "No hay ejecución SAST válida en pipeline.", evidence)


class SastRiskEvaluator(_Evaluator):
    control_id = "CTL-SAST-02"

    def evaluate(self) -> ControlEvaluationResult:
        open_findings = [
            finding
            for finding, status in zip(
                self.store.sast_findings,
                _effective_statuses(self.store, "sast", self.store.sast_findings),
                strict=True,
            )
            if status in OPEN_FINDING_STATUSES and _sast_severity(finding) in HIGH_RISK_SEVERITIES
        ]
        critical = sum(1 for finding in open_findings if _sast_severity(finding) == "critical")
        high = sum(1 for finding in open_findings if _sast_severity(finding) == "high")
        evidence = [self.metric("Críticos abiertos", critical), self.metric("Altos abiertos", high)]
        rationale = f"{critical} críticos y {high} altos SAST abiertos."
        if critical == 0 and high <= 3:
            return self.result("fulfilled", rationale, evidence)
        if critical <= 1 and high <= 8:
            return self.result("partial", rationale, evidence)
        return self.result("not_fulfilled", rationale, evidence)


class SastReviewSlaEvaluator(_Evaluator):
    control_id = "CTL-SAST-03"

    def evaluate(self) -> ControlEvaluationResult:
        statuses = _effective_statuses(self.store, "sast", self.store.sast_findings)
        candidates = [
            finding
            for finding, status in zip(self.store.sast_findings, statuses, strict=True)
            if status in {"new", "unreviewed"} and _sast_severity(finding) in HIGH_RISK_SEVERITIES
        ]
        overdue = _overdue_findings(
            candidates,
            self.store.first_seen_sast([finding.fingerprint for finding in candidates if finding.fingerprint]),
            self.store.reference_time,
        )
        evidence = [self.metric("Pendientes críticos/altos", len(candidates)), self.metric("Fuera de SLA", len(overdue))]
        if overdue:
            return self.result("not_fulfilled", f"{len(overdue)} hallazgos SAST críticos/altos superan 7 días sin revisión.", evidence)
        if candidates:
            return self.result("partial", f"{len(candidates)} hallazgos SAST críticos/altos siguen pendientes dentro del SLA.", evidence)
        return self.result("fulfilled", "No hay hallazgos SAST críticos/altos nuevos o sin revisar.", evidence)


class CertComplianceEvaluator(_Evaluator):
    control_id = "CTL-CERT-01"

    def evaluate(self) -> ControlEvaluationResult:
        findings = _compliance_by_standard(self.store.compliance_findings, "cert")
        return _compliance_threshold_result(self, findings, "CERT")


class MisraComplianceEvaluator(_Evaluator):
    control_id = "CTL-MISRA-01"

    def evaluate(self) -> ControlEvaluationResult:
        findings = _compliance_by_standard(self.store.compliance_findings, "misra")
        return _compliance_threshold_result(self, findings, "MISRA", fulfilled_requires_zero_critical=True)


class SbomGeneratedEvaluator(_Evaluator):
    control_id = "CTL-SBOM-01"

    def evaluate(self) -> ControlEvaluationResult:
        sboms = _sbom_artifacts(self.store)
        components = self.store.product_components
        evidence = [self.metric("SBOM archivados", len(sboms)), self.metric("Componentes normalizados", len(components))]
        if sboms and components:
            return self.result("fulfilled", f"{len(sboms)} SBOM archivados y {len(components)} componentes normalizados.", evidence)
        if sboms or components:
            return self.result("partial", f"SBOM={len(sboms)}; componentes normalizados={len(components)}.", evidence)
        return self.result("not_fulfilled", "No hay SBOM archivado ni inventario normalizado para esta ejecución.", evidence)


class SbomFormatEvaluator(_Evaluator):
    control_id = "CTL-SBOM-02"

    def evaluate(self) -> ControlEvaluationResult:
        sboms = _sbom_artifacts(self.store)
        standard = [
            artifact
            for artifact in sboms
            if _contains_any(f"{artifact.logical_name} {artifact.storage_uri}", ("cyclonedx", "spdx", "cdx"))
        ]
        evidence = [
            self.metric("SBOM detectados", len(sboms)),
            self.metric("SBOM estándar", len(standard)),
            self.metric("Fuentes parseadas", ", ".join(sorted(self.store.component_source_types)) or "0"),
        ]
        if standard and self.store.component_source_types:
            return self.result("fulfilled", f"SBOM estándar detectado y parseado: {len(standard)} artefactos.", evidence)
        if sboms:
            return self.result("partial", "Existe SBOM, pero el formato o el parseo no quedan plenamente acreditados.", evidence)
        return self.result("not_fulfilled", "No hay SBOM estándar procesable.", evidence)


class ScaExecutionEvaluator(_Evaluator):
    control_id = "CTL-SCA-01"

    def evaluate(self) -> ControlEvaluationResult:
        runs = self.store.successful_tool_runs_matching("grype", "owasp", "emba")
        sources = {
            source
            for source in self.store.component_source_types
            if source in {"syft_sbom", "emba_sbom", "manual_manifest"}
        }
        evidence = [self.metric("Runs SCA correctos", len(runs)), self.metric("Fuentes de inventario", len(sources))]
        if runs and len(sources) >= 2:
            return self.result("fulfilled", f"SCA ejecutado con {len(runs)} runs válidos y {len(sources)} fuentes de inventario.", evidence)
        if runs or sources:
            return self.result("partial", f"Cobertura SCA parcial: {len(runs)} runs válidos, {len(sources)} fuentes.", evidence)
        return self.result("not_fulfilled", "No hay análisis SCA válido para esta ejecución.", evidence)


class ScaRiskEvaluator(_SemiautomaticEvaluator):
    control_id = "CTL-SCA-02"

    def evaluate(self) -> ControlEvaluationResult:
        return _epss_cvss_result(self, _impacting_sca_findings(self.store), "dependencias incluidas")


class ScaReviewSlaEvaluator(_Evaluator):
    control_id = "CTL-SCA-03"

    def evaluate(self) -> ControlEvaluationResult:
        return _sca_review_sla_result(self, "CVEs críticas/altas")


class FuzzingSurfaceEvaluator(_Evaluator):
    control_id = "CTL-FUZ-01"

    def evaluate(self) -> ControlEvaluationResult:
        evidence_rows = self.store.fuzzing_evidence
        successful = [item for item in evidence_rows if item.result.status == "success" or item.tool_run.status == "success"]
        evidence = [self.metric("Harnesses con fuzzing", len({item.result.harness_name for item in evidence_rows}))]
        if not evidence_rows:
            return self.result("not_fulfilled", "No hay resultados de fuzzing para esta ejecución.", evidence)
        if successful:
            harnesses = {item.result.harness_name for item in successful}
            return self.result("fulfilled", f"Fuzzing ejecutado en {len(harnesses)} harnesses.", evidence)
        return self.result("partial", "Hay resultados de fuzzing, pero sin finalización correcta.", evidence)


class FuzzingSanitizersEvaluator(_Evaluator):
    control_id = "CTL-FUZ-02"

    def evaluate(self) -> ControlEvaluationResult:
        runs = self.store.tool_runs_matching("fuzz", "libfuzzer")
        commands = " ".join(run.command_summary or "" for run in runs).lower()
        sanitizers = _configured_sanitizers(commands)
        has_asan = "address" in sanitizers
        has_ubsan = "undefined" in sanitizers
        evidence = [self.metric("ASan detectado", "sí" if has_asan else "no"), self.metric("UBSan detectado", "sí" if has_ubsan else "no")]
        if has_asan and has_ubsan:
            return self.result("fulfilled", "La ejecución de fuzzing evidencia ASan y UBSan en el resumen o entorno registrado.", evidence)
        if has_asan or has_ubsan:
            return self.result("partial", "Solo se evidencia un sanitizer en los comandos de fuzzing.", evidence)
        if self.store.fuzzing_evidence:
            return self.result("partial", "Hay fuzzing, pero no se persiste evidencia explícita de sanitizers.", evidence)
        return self.result("not_fulfilled", "No hay fuzzing ni evidencia de sanitizers.", evidence)


class FuzzingDurationEvaluator(_Evaluator):
    control_id = "CTL-FUZ-03"

    def evaluate(self) -> ControlEvaluationResult:
        duration_rows = [
            (item.result.harness_name, _duration_seconds(item.result, item.tool_run))
            for item in self.store.fuzzing_evidence
        ]
        calculated = [(harness, duration) for harness, duration in duration_rows if duration is not None]
        evidence = [self.metric("Campañas con duración calculable", len(calculated))]
        if not calculated:
            return self.result("not_fulfilled", "No hay duración calculable de campañas de fuzzing.", evidence)
        minimum = min(duration for _, duration in calculated)
        shortest_harnesses = [harness for harness, duration in calculated if duration == minimum]
        evidence.append(self.metric("Duración mínima", f"{round(minimum)} s"))
        evidence.append(
            self.metric(
                "Duración por harness",
                _format_harness_durations(calculated),
            )
        )
        rationale = (
            f"Duración mínima de fuzzing: {round(minimum)} s "
            f"en {', '.join(shortest_harnesses)}."
        )
        if minimum >= 600:
            return self.result("fulfilled", rationale, evidence)
        if minimum >= 60:
            return self.result("partial", f"{rationale} Cumple como smoke test.", evidence)
        return self.result("not_fulfilled", f"{rationale} Duración insuficiente.", evidence)


class FuzzingCrashTriageEvaluator(_SemiautomaticEvaluator):
    control_id = "CTL-FUZ-04"

    def evaluate(self) -> ControlEvaluationResult:
        counts = Counter(crash.status for crash in self.store.fuzzing_crashes)
        untriaged = counts["new"] + counts["unreviewed"]
        assigned = counts["confirmed"]
        evidence = [self.metric("Crashes sin triar", untriaged), self.metric("Crashes reproducidos/asignados", assigned)]
        if untriaged:
            return self.result("not_fulfilled", f"{untriaged} crashes siguen sin revisar o clasificar.", evidence)
        if assigned:
            return self.result("partial", f"{assigned} crashes están triados pero pendientes de cierre.", evidence)
        return self.result("fulfilled", "No hay crashes de fuzzing sin triar.", evidence)


class FuzzingCorpusEvaluator(_Evaluator):
    control_id = "CTL-FUZ-05"

    def evaluate(self) -> ControlEvaluationResult:
        results = [item.result for item in self.store.fuzzing_evidence]
        used = sum(1 for result in results if result.persistent_corpus_used)
        synced = sum(1 for result in results if result.persistent_synced)
        total = len(results)
        evidence = [
            self.metric("Harnesses", total),
            self.metric("Usan corpus persistente", f"{used}/{total}" if total else 0),
            self.metric("Sincronizan corpus", f"{synced}/{total}" if total else 0),
        ]
        if not results:
            return self.result("not_fulfilled", "No hay resultados de fuzzing para verificar corpus.", evidence)
        rationale = (
            f"{synced}/{total} corpus sincronizados; "
            f"{used}/{total} usan corpus persistente."
        )
        if all(result.persistent_corpus_used and result.persistent_synced for result in results):
            return self.result("fulfilled", rationale, evidence)
        if used or synced:
            return self.result("partial", rationale, evidence)
        return self.result("not_fulfilled", f"{rationale} Las campañas parten del corpus semilla.", evidence)


class HardeningEvaluator(_Evaluator):
    control_id = "CTL-HAR-01"

    def evaluate(self) -> ControlEvaluationResult:
        results = self.store.hardening_results
        binary_artifacts = [
            artifact
            for artifact in self.store.artifacts
            if artifact.artifact_type == "binary" or _contains_any(artifact.logical_name, ("elf", "bin", "firmware"))
        ]
        evidence = [self.metric("Resultados checksec", len(results)), self.metric("Artefactos binarios", len(binary_artifacts))]
        if not results and not binary_artifacts:
            return self.result("not_applicable", "No hay binario ELF aplicable en la ejecución.", evidence)
        if not results:
            return self.result("not_fulfilled", "Hay binarios, pero no hay resultados de hardening/checksec.", evidence)
        failures = [result for result in results if not result.passed]
        critical_failures = [result for result in failures if _has_critical_hardening_gap(result)]
        evidence.extend([self.metric("Binarios evaluados", len(results)), self.metric("Fallos críticos", len(critical_failures))])
        if not failures:
            return self.result("fulfilled", f"{len(results)} binarios superan la política de hardening.", evidence)
        if not critical_failures:
            return self.result("partial", f"{len(failures)} binarios tienen carencias no críticas.", evidence)
        return self.result("not_fulfilled", f"{len(critical_failures)} binarios tienen carencias críticas de hardening.", evidence)


class MonitoringExecutionEvaluator(_Evaluator):
    control_id = "CTL-MON-01"

    def evaluate(self) -> ControlEvaluationResult:
        latest = self.store.latest_offline_reanalysis
        evidence = [self.metric("Reevaluación offline detectada", "sí" if latest else "no")]
        if latest is None:
            return self.result("not_fulfilled", "No hay reevaluaciones offline registradas para el proyecto.", evidence)
        age = self.store.reference_time - as_utc(latest.started_at)
        evidence.extend([self.metric("Estado última reevaluación", latest.status), self.metric("Antigüedad", f"{age.days} días")])
        if latest.status == "success" and age <= RECENT_MONITORING_WINDOW:
            return self.result("fulfilled", f"Última reevaluación correcta hace {age.days} días.", evidence)
        if latest.status in WARNING_EXECUTION_STATUSES or age > RECENT_MONITORING_WINDOW:
            return self.result("partial", f"Última reevaluación: estado={latest.status}, antigüedad={age.days} días.", evidence)
        return self.result("partial", f"Reevaluación registrada con estado {latest.status}.", evidence)


class VulnerabilityBundleEvaluator(_Evaluator):
    control_id = "CTL-MON-02"

    def evaluate(self) -> ControlEvaluationResult:
        bundle = self.store.vulnerability_bundle
        if bundle is None:
            return self.result("not_fulfilled", "La ejecución no referencia un bundle de vulnerabilidades.", [self.metric("Bundle", "ausente")])
        valid_until = getattr(bundle, "valid_until", None)
        signature_verified = bool(getattr(bundle, "signature_verified", False))
        sha256 = getattr(bundle, "sha256", None)
        is_current = valid_until is not None and as_utc(valid_until) >= self.store.reference_time
        valid_until_text = _format_madrid_datetime(valid_until) if valid_until else "N/A"
        evidence = [
            self.metric("Vigente", "sí" if is_current else "no"),
            self.metric("Vigente hasta", valid_until_text),
            self.metric("Firma verificada", "sí" if signature_verified else "no"),
            self.metric("SHA-256", "presente" if sha256 else "ausente"),
        ]
        if is_current and signature_verified and sha256:
            return self.result("fulfilled", f"Bundle vigente hasta {valid_until_text}, con hash y firma verificada.", evidence)
        if is_current and sha256:
            return self.result("partial", f"Bundle vigente hasta {valid_until_text}, pero sin verificación criptográfica completa.", evidence)
        return self.result("not_fulfilled", "Bundle ausente, caducado o no verificable.", evidence)


class MonitoringRiskEvaluator(_SemiautomaticEvaluator):
    control_id = "CTL-MON-03"

    def evaluate(self) -> ControlEvaluationResult:
        monitor_execution = self.store.monitoring_execution
        if monitor_execution is None:
            return self.result(
                "not_fulfilled",
                "No hay reevaluación offline disponible para evaluar nuevas CVEs.",
                [self.metric("Ejecución monitorizada", "ausente")],
            )
        result = _epss_cvss_result(
            self,
            _impacting_sca_findings(self.store, self.store.monitoring_visible_sca_findings),
            "CVEs nuevas visibles en monitorización continua",
        )
        return result.with_context(
            rationale_suffix=_monitoring_context_note(self.store),
            evidence=_monitoring_context_evidence(self),
        )


class MonitoringAlertsEvaluator(_Evaluator):
    control_id = "CTL-MON-04"

    def evaluate(self) -> ControlEvaluationResult:
        monitor_execution = self.store.monitoring_execution
        if monitor_execution is None:
            return self.result(
                "not_fulfilled",
                "No hay reevaluación offline disponible para evaluar alertas.",
                [self.metric("Ejecución monitorizada", "ausente")],
            )
        result = _sca_review_sla_result(
            self,
            "alertas críticas/altas",
            findings=self.store.monitoring_visible_sca_findings,
            reference_time=self.store.monitoring_reference_time,
        )
        return result.with_context(
            rationale_suffix=_monitoring_context_note(self.store),
            evidence=_monitoring_context_evidence(self),
        )


EVALUATOR_CLASSES = (
    PreCommitSecretsEvaluator,
    SecretPipelineEvaluator,
    OpenSecretsEvaluator,
    SastExecutionEvaluator,
    SastRiskEvaluator,
    SastReviewSlaEvaluator,
    CertComplianceEvaluator,
    MisraComplianceEvaluator,
    SbomGeneratedEvaluator,
    SbomFormatEvaluator,
    ScaExecutionEvaluator,
    ScaRiskEvaluator,
    ScaReviewSlaEvaluator,
    FuzzingSurfaceEvaluator,
    FuzzingSanitizersEvaluator,
    FuzzingDurationEvaluator,
    FuzzingCrashTriageEvaluator,
    FuzzingCorpusEvaluator,
    HardeningEvaluator,
    MonitoringExecutionEvaluator,
    VulnerabilityBundleEvaluator,
    MonitoringRiskEvaluator,
    MonitoringAlertsEvaluator,
)


def evaluate_computed_controls(db: Session, execution: dict) -> list[ControlEvaluationResult]:
    store = SecurityControlEvidenceStore(db, execution)
    return [evaluator_class(store).evaluate() for evaluator_class in EVALUATOR_CLASSES]


def _effective_statuses(store: SecurityControlEvidenceStore, finding_type: str, findings: Sequence[object]) -> list[str]:
    fingerprints = [getattr(finding, "fingerprint", None) for finding in findings if getattr(finding, "fingerprint", None)]
    triage = store.triage_statuses(finding_type, fingerprints)
    return [triage.get(getattr(finding, "fingerprint", "") or "", getattr(finding, "status")) for finding in findings]


def _successful_tool_families(tool_runs: Iterable[ToolRun], families: dict[str, tuple[str, ...]]) -> list[str]:
    successful: list[str] = []
    for label, needles in families.items():
        if any(tool_run.status == "success" and _contains_any(tool_run.tool_name, needles) for tool_run in tool_runs):
            successful.append(label)
    return successful


def _compliance_by_standard(findings: Iterable[ComplianceFinding], standard: str) -> list[ComplianceFinding]:
    return [
        finding
        for finding in findings
        if standard in f"{finding.standard} {finding.rule_id} {finding.rule_name}".lower()
        and finding.status in OPEN_FINDING_STATUSES
    ]


def _compliance_threshold_result(
    evaluator: _Evaluator,
    findings: list[ComplianceFinding],
    label: str,
    fulfilled_requires_zero_critical: bool = False,
) -> ControlEvaluationResult:
    severities = [_compliance_severity(finding) for finding in findings]
    critical = severities.count("critical")
    high = severities.count("high")
    evidence = [
        evaluator.metric(f"Hallazgos {label} abiertos", len(findings)),
        evaluator.metric("Críticos", critical),
        evaluator.metric("Altos", high),
    ]
    rationale = f"{critical} críticos y {high} altos {label} abiertos."
    if critical == 0 and high <= 3:
        return evaluator.result("fulfilled", rationale, evidence)
    if (critical == 0 if fulfilled_requires_zero_critical else critical <= 1) and high <= 8:
        return evaluator.result("partial", rationale, evidence)
    return evaluator.result("not_fulfilled", rationale, evidence)


def _compliance_severity(finding: ComplianceFinding) -> str:
    raw = f"{finding.severity} {finding.rule_name} {finding.message}".lower()
    if "mandatory" in raw or "obligatoria" in raw:
        return "critical"
    if "required" in raw or "requerida" in raw:
        return "high"
    if finding.severity in {"critical", "high", "medium", "low"}:
        return finding.severity
    return "medium"


def _sbom_artifacts(store: SecurityControlEvidenceStore):
    return [
        artifact
        for artifact in store.artifacts
        if artifact.artifact_type == "sbom"
        or _contains_any(f"{artifact.logical_name} {artifact.storage_uri}", ("sbom", "cyclonedx", "spdx", "cdx"))
    ]


def _impacting_sca_findings(
    store: SecurityControlEvidenceStore,
    findings: Sequence[ScaFinding] | None = None,
) -> list[ScaFinding]:
    findings = list(findings if findings is not None else store.sca_findings)
    return [
        finding
        for finding, status in zip(
            findings,
            _effective_statuses(store, "sca", findings),
            strict=True,
        )
        if finding.product_impact and status in OPEN_FINDING_STATUSES and finding.reported_severity in HIGH_RISK_SEVERITIES
    ]


def _epss_cvss_result(evaluator: _Evaluator, findings: list[ScaFinding], context: str) -> ControlEvaluationResult:
    critical = sum(1 for finding in findings if finding.reported_severity == "critical")
    high = sum(1 for finding in findings if finding.reported_severity == "high")
    max_epss = max((_epss(finding) for finding in findings), default=0.0)
    exploit_like = sum(1 for finding in findings if _has_exploit_reference(finding))
    evidence = [
        evaluator.metric("CVEs críticas", critical),
        evaluator.metric("CVEs altas", high),
        evaluator.metric("EPSS máximo", f"{max_epss * 100:.3f}%"),
        evaluator.metric("Referencias KEV/exploit", exploit_like),
    ]
    rationale = f"{critical} críticas, {high} altas, EPSS máximo {max_epss * 100:.3f}% en {context}."
    if max_epss >= 0.05 or critical > 3 or high > 10 or exploit_like:
        return evaluator.result("not_fulfilled", rationale, evidence)
    if max_epss >= 0.005 or critical == 3 or high > 5:
        return evaluator.result("partial", rationale, evidence)
    return evaluator.result("fulfilled", rationale, evidence)


def _sca_review_sla_result(
    evaluator: _Evaluator,
    label: str,
    findings: Sequence[ScaFinding] | None = None,
    reference_time=None,
) -> ControlEvaluationResult:
    findings = list(findings if findings is not None else evaluator.store.sca_findings)
    reference_time = reference_time or evaluator.store.reference_time
    findings = [
        finding
        for finding, status in zip(
            findings,
            _effective_statuses(evaluator.store, "sca", findings),
            strict=True,
        )
        if finding.product_impact
        and status in {"new", "unreviewed"}
        and finding.reported_severity in HIGH_RISK_SEVERITIES
    ]
    overdue = _overdue_findings(
        findings,
        evaluator.store.first_seen_sca([finding.fingerprint for finding in findings if finding.fingerprint]),
        reference_time,
    )
    evidence = [evaluator.metric("Pendientes", len(findings)), evaluator.metric("Fuera de SLA", len(overdue))]
    if overdue:
        return evaluator.result("not_fulfilled", f"{len(overdue)} {label} superan 7 días sin revisión.", evidence)
    if findings:
        return evaluator.result("partial", f"{len(findings)} {label} siguen pendientes dentro del SLA.", evidence)
    return evaluator.result("fulfilled", f"No hay {label} nuevas o sin revisar.", evidence)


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


def _epss(finding: ScaFinding) -> float:
    value = getattr(finding.vulnerability, "epss_score", None)
    return float(value or 0)


def _has_exploit_reference(finding: ScaFinding) -> bool:
    refs = getattr(finding.vulnerability, "reference_urls", None)
    if not refs:
        return False
    if isinstance(refs, list):
        haystack = " ".join(str(item) for item in refs)
    else:
        haystack = str(refs)
    return _contains_any(haystack, ("known_exploited", "kev", "cisa", "exploit-db", "exploit"))


def _overdue_findings(findings: Sequence[SastFinding] | Sequence[ScaFinding], first_seen: dict[str, object], reference_time):
    overdue = []
    for finding in findings:
        observed_at = first_seen.get(finding.fingerprint or "") or reference_time
        if reference_time - as_utc(observed_at) > REVIEW_SLA:
            overdue.append(finding)
    return overdue


def _configured_sanitizers(text: str) -> set[str]:
    aliases = {
        "address": "address",
        "asan": "address",
        "addresssanitizer": "address",
        "undefined": "undefined",
        "ubsan": "undefined",
        "undefinedbehaviorsanitizer": "undefined",
        "memory": "memory",
        "msan": "memory",
        "memorysanitizer": "memory",
    }
    detected: set[str] = set()
    runtime_options = {
        "asan_options": "address",
        "ubsan_options": "undefined",
        "msan_options": "memory",
    }
    for token, normalized in runtime_options.items():
        if re.search(rf"(?:^|[\s;]){token}\s*:", text):
            detected.add(normalized)
    for match in re.finditer(r"(?:-f)?sanitizers?\s*[:=]\s*([a-z0-9_,+-]+)", text):
        for token in re.split(r"[,+\s]+", match.group(1)):
            normalized = aliases.get(token.strip())
            if normalized:
                detected.add(normalized)
    for match in re.finditer(r"-fsanitize=([a-z0-9_,+-]+)", text):
        for token in re.split(r"[,+\s]+", match.group(1)):
            normalized = aliases.get(token.strip())
            if normalized:
                detected.add(normalized)
    for token, normalized in aliases.items():
        if token in text:
            detected.add(normalized)
    return detected


def _duration_seconds(result: FuzzingResult, tool_run: ToolRun) -> float | None:
    if result.execs_per_sec and Decimal(result.execs_per_sec) > 0:
        return float(Decimal(result.execs_total) / Decimal(result.execs_per_sec))
    if tool_run.started_at and tool_run.finished_at:
        duration = (as_utc(tool_run.finished_at) - as_utc(tool_run.started_at)).total_seconds()
        return duration if duration > 0 else None
    return None


def _format_harness_durations(durations: Sequence[tuple[str, float]]) -> str:
    return ", ".join(f"{harness}: {round(duration)} s" for harness, duration in durations)


def _format_madrid_datetime(value) -> str:
    return as_utc(value).astimezone(MADRID_TZ).strftime("%d/%m/%Y %H:%M Europe/Madrid")


def _monitoring_context_note(store: SecurityControlEvidenceStore) -> str:
    execution = store.monitoring_execution
    if execution is None:
        return ""
    build = f"build {execution.build_number}" if execution.build_number is not None else "build N/A"
    visible = len(store.monitoring_visible_sca_findings)
    return f"Evaluado sobre {visible} CVEs nuevas visibles de la reevaluación offline {build}."


def _monitoring_context_evidence(evaluator: _Evaluator) -> tuple[ControlEvaluationEvidence, ...]:
    execution = evaluator.store.monitoring_execution
    if execution is None:
        return ()
    build = execution.build_number or "N/A"
    started_at = getattr(execution, "started_at", None)
    if started_at is not None:
        timestamp = _format_madrid_datetime(started_at)
        execution_label = f"Build {build} · {timestamp}"
    else:
        execution_label = f"Build {build}"
    return (
        evaluator.metric("Ejecución monitorizada", execution_label),
        evaluator.metric("CVEs nuevas visibles", len(evaluator.store.monitoring_visible_sca_findings)),
    )


def _has_critical_hardening_gap(result: HardeningResult) -> bool:
    return (
        not result.nx
        or not result.pie
        or result.relro.lower() != "full"
        or not result.canary
    )
