from datetime import UTC, datetime
from decimal import Decimal
from types import SimpleNamespace
from uuid import uuid4

from app.security_controls.assessment import (
    ControlAssessmentOverride,
    build_security_control_audit,
)
from app.security_controls.evaluators.automatic import (
    FuzzingCorpusEvaluator,
    FuzzingDurationEvaluator,
    FuzzingSanitizersEvaluator,
    MonitoringRiskEvaluator,
    VulnerabilityBundleEvaluator,
)
from app.security_controls.evaluators.base import (
    ControlEvaluationEvidence,
    ControlEvaluationResult,
)
from app.security_controls.evaluators.evidence import FuzzingRunEvidence


def _execution() -> dict:
    return {
        "id": uuid4(),
        "project_name": "Proyecto Demo",
        "build_number": 72,
    }


def test_security_control_audit_applies_manual_overrides_without_persistence() -> None:
    audit = build_security_control_audit(
        _execution(),
        overrides=[
            ControlAssessmentOverride(
                control_id="CTL-GOV-01",
                status="fulfilled",
                reviewer_comment="Completo para el alcance actual.",
                reviewer="auditor",
            )
        ],
    )

    control = next(
        item
        for category in audit["categories"]
        for item in category["controls"]
        if item["id"] == "CTL-GOV-01"
    )

    assert control["status"] == "fulfilled"
    assert control["status_source"] == "manual_input"
    assert control["reviewer_comment"] == "Completo para el alcance actual."
    assert audit["summary"]["assessed_controls"] > 0


def test_security_control_audit_keeps_computed_controls_pending_without_evidence() -> None:
    audit = build_security_control_audit(_execution())
    controls = [item for category in audit["categories"] for item in category["controls"]]

    computed_pending = [
        control
        for control in controls
        if control["control_type"] != "manual" and control["status"] == "not_evaluated"
    ]
    manual_pending = [
        control
        for control in controls
        if control["control_type"] == "manual" and control["status"] == "not_evaluated"
    ]

    assert computed_pending
    assert all(control["status_source"] == "not_evaluated" for control in computed_pending)
    assert manual_pending


def test_security_control_audit_uses_automatic_evaluation_results() -> None:
    audit = build_security_control_audit(
        _execution(),
        automatic_results=[
            ControlEvaluationResult(
                control_id="CTL-HAR-01",
                status="not_fulfilled",
                source="automatic",
                rationale="No hay resultados de hardening/checksec.",
                evidence=(
                    ControlEvaluationEvidence(label="Resultados checksec", value="0"),
                ),
            )
        ],
    )

    control = next(
        item
        for category in audit["categories"]
        for item in category["controls"]
        if item["id"] == "CTL-HAR-01"
    )

    assert control["status"] == "not_fulfilled"
    assert control["status_source"] == "automatic"
    assert control["rationale"] == "No hay resultados de hardening/checksec."
    assert control["evaluation_evidence"] == [
        {"label": "Resultados checksec", "value": "0", "detail": None}
    ]


def test_security_control_audit_excludes_not_applicable_from_score_denominator() -> None:
    audit = build_security_control_audit(
        _execution(),
        automatic_results=[
            ControlEvaluationResult(
                control_id="CTL-HAR-01",
                status="not_applicable",
                source="automatic",
                rationale="No hay binario ELF aplicable.",
            )
        ],
    )

    control = next(
        item
        for category in audit["categories"]
        for item in category["controls"]
        if item["id"] == "CTL-HAR-01"
    )

    assert control["status"] == "not_applicable"
    assert control["score_points"] == 0
    assert control["max_score_points"] == 0
    assert audit["summary"]["not_applicable"] == 1


def test_security_control_audit_framework_summary_uses_full_names() -> None:
    audit = build_security_control_audit(_execution())
    labels = {framework["key"]: framework["label"] for framework in audit["framework_summary"]}

    assert labels["ssdf-pw"] == "NIST SSDF: producción de software seguro (PW)"


def test_fuzzing_duration_prefers_execution_rate_over_zero_tool_run_delta() -> None:
    evaluator = FuzzingDurationEvaluator(
        SimpleNamespace(
            fuzzing_evidence=[
                FuzzingRunEvidence(
                    result=SimpleNamespace(
                        harness_name="fuzz_packet",
                        execs_total=12_000,
                        execs_per_sec=Decimal("120"),
                    ),
                    tool_run=SimpleNamespace(
                        started_at=datetime(2026, 5, 30, 10, 0, tzinfo=UTC),
                        finished_at=datetime(2026, 5, 30, 10, 0, tzinfo=UTC),
                    ),
                )
            ]
        )
    )

    result = evaluator.evaluate()

    assert result.status == "partial"
    assert "100 s" in (result.rationale or "")


def test_fuzzing_corpus_rationale_reports_used_and_synced_ratios() -> None:
    evaluator = FuzzingCorpusEvaluator(
        SimpleNamespace(
            fuzzing_evidence=[
                FuzzingRunEvidence(
                    result=SimpleNamespace(
                        persistent_corpus_used=True,
                        persistent_synced=True,
                    ),
                    tool_run=SimpleNamespace(),
                ),
                FuzzingRunEvidence(
                    result=SimpleNamespace(
                        persistent_corpus_used=False,
                        persistent_synced=True,
                    ),
                    tool_run=SimpleNamespace(),
                ),
            ]
        )
    )

    result = evaluator.evaluate()

    assert result.status == "partial"
    assert result.rationale == "2/2 corpus sincronizados; 1/2 usan corpus persistente."


def test_fuzzing_sanitizers_evaluator_accepts_normalized_summary() -> None:
    store = SimpleNamespace(
        tool_runs_matching=lambda *terms: [
            SimpleNamespace(command_summary="fuzzing project hook; sanitizers=address,undefined")
        ],
        fuzzing_evidence=[],
    )
    evaluator = FuzzingSanitizersEvaluator(store)

    result = evaluator.evaluate()

    assert result.status == "fulfilled"


def test_fuzzing_sanitizers_evaluator_accepts_runtime_options_summary() -> None:
    store = SimpleNamespace(
        tool_runs_matching=lambda *terms: [
            SimpleNamespace(
                command_summary=(
                    "fuzzing project hook; ASAN_OPTIONS: abort_on_error=1; "
                    "UBSAN_OPTIONS: print_stacktrace=1"
                )
            )
        ],
        fuzzing_evidence=[],
    )
    evaluator = FuzzingSanitizersEvaluator(store)

    result = evaluator.evaluate()

    assert result.status == "fulfilled"


def test_vulnerability_bundle_evaluator_reports_valid_until_in_madrid_time() -> None:
    evaluator = VulnerabilityBundleEvaluator(
        SimpleNamespace(
            vulnerability_bundle=SimpleNamespace(
                valid_until=datetime(2026, 6, 1, 10, 0, tzinfo=UTC),
                signature_verified=True,
                sha256="abc123",
            ),
            reference_time=datetime(2026, 5, 31, 10, 0, tzinfo=UTC),
        )
    )

    result = evaluator.evaluate()

    assert result.status == "fulfilled"
    assert "01/06/2026 12:00 Europe/Madrid" in (result.rationale or "")
    assert any(
        item.label == "Vigente hasta" and item.value == "01/06/2026 12:00 Europe/Madrid"
        for item in result.evidence
    )


def test_monitoring_risk_uses_visible_monitoring_findings_only() -> None:
    hidden_duplicate = SimpleNamespace(
        product_impact=True,
        status="new",
        fingerprint="duplicate",
        reported_severity="critical",
        vulnerability=SimpleNamespace(epss_score=Decimal("0.900"), reference_urls=(), vulnerability_id="CVE-1"),
    )
    evaluator = MonitoringRiskEvaluator(
        SimpleNamespace(
            monitoring_execution=SimpleNamespace(
                id=uuid4(),
                build_number=72,
                started_at=datetime(2026, 5, 31, 9, 0, tzinfo=UTC),
            ),
            monitoring_sca_findings=[hidden_duplicate],
            monitoring_visible_sca_findings=[],
            triage_statuses=lambda finding_type, fingerprints: {},
        )
    )

    result = evaluator.evaluate()

    assert result.status == "fulfilled"
    assert "0 críticas, 0 altas" in (result.rationale or "")
    assert any(item.label == "CVEs nuevas visibles" and item.value == "0" for item in result.evidence)
