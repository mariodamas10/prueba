from datetime import datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest

import app.services.sca_deterministic_assessment_service as service_module
from app.schemas.sca_assessment import ScaDeterministicAssessmentRead
from app.main import app
from app.services.sca_assessment_errors import ScaAssessmentIdentityError
from app.services.sca_deterministic_assessment_service import (
    SCA_ASSESSMENT_RULE_VERSION,
    ScaDeterministicAssessmentService,
    build_assessment_context,
    build_deterministic_evaluation,
)


def _deterministic(
    *,
    status: str,
    identity: str,
    version: str,
    configuration: str,
    complete: bool,
) -> dict:
    return {
        "evaluation_status": status,
        "identity_evaluation": {
            "status": identity,
            "observed_cpe": "cpe:2.3:a:sqlite:sqlite:3.39.1:*:*:*:*:*:*:*",
            "scanner_candidate_cpes": [],
            "matched_nvd_cpes": ["cpe:2.3:a:sqlite:sqlite:*:*:*:*:*:*:*:*"],
            "reason_codes": [],
        },
        "version_evaluation": {
            "status": version,
            "observed_version": "3.39.1",
            "comparison_scheme": "generic_dotted",
            "matched_constraints": [
                {
                    "configuration_index": 0,
                    "node_path": "configurations[0].nodes[0].cpeMatch[0]",
                    "criteria": "cpe:2.3:a:sqlite:sqlite:*:*:*:*:*:*:*:*",
                    "version_start_including": "3.0.0",
                    "version_start_excluding": None,
                    "version_end_including": None,
                    "version_end_excluding": "3.50.2",
                    "result": version,
                }
            ],
            "reason_codes": [],
        },
        "configuration_evaluation": {
            "status": configuration,
            "complete": complete,
            "evaluated_nodes": [],
            "unresolved_conditions": [],
            "reason_codes": [],
        },
        "limitations": [],
        "facts": ["Hecho determinista verificable."],
    }


def _context(
    *,
    status: str = "applicable",
    identity: str = "compatible",
    version: str = "within_range",
    configuration: str = "satisfied",
    complete: bool = True,
    build: bool = True,
    runtime: bool = True,
    independence: str = "independent",
    circular: bool = False,
) -> dict:
    return {
        "observed_component": {
            "name": "sqlite",
            "version": "3.39.1",
            "purl": None,
            "cpe": "cpe:2.3:a:sqlite:sqlite:3.39.1:*:*:*:*:*:*:*",
            "identity_provenance": ["manual_manifest"],
        },
        "product_presence": {
            "included_in_product_build": build,
            "included_in_runtime_artifact": runtime,
        },
        "deterministic_applicability": _deterministic(
            status=status,
            identity=identity,
            version=version,
            configuration=configuration,
            complete=complete,
        ),
        "data_quality": {
            "component_identity_strength": "strong",
            "component_identity_independence": independence,
            "nvd_retrieval_quality": "complete" if complete else "partial",
            "nvd_context_complete": complete,
            "circular_identity_evidence_risk": circular,
            "version_comparison_reliability": (
                "indeterminate"
                if version == "indeterminate"
                else "supported_generic_dotted"
            ),
        },
    }


@pytest.mark.parametrize(
    ("context", "expected_verdict"),
    [
        (_context(), "probable_true_positive"),
        (
            _context(
                status="not_applicable",
                version="outside_range",
                configuration="not_satisfied",
            ),
            "probable_false_positive",
        ),
        (
            _context(
                status="not_applicable",
                identity="incompatible",
                version="indeterminate",
                configuration="not_satisfied",
            ),
            "probable_false_positive",
        ),
        (
            _context(
                status="indeterminate",
                version="indeterminate",
                configuration="indeterminate",
                complete=False,
            ),
            "needs_review",
        ),
        (_context(build=False, runtime=False), "needs_review"),
        (_context(complete=False), "needs_review"),
    ],
)
def test_verdict_rules_are_conservative(context: dict, expected_verdict: str) -> None:
    evaluation = build_deterministic_evaluation(context)

    assert evaluation.verdict == expected_verdict


def test_false_positive_requires_deterministic_non_applicability() -> None:
    evaluation = build_deterministic_evaluation(
        _context(
            status="indeterminate",
            identity="incompatible",
            version="outside_range",
            configuration="indeterminate",
            complete=False,
        )
    )

    assert evaluation.verdict == "needs_review"


def test_scanner_only_or_circular_identity_reduces_confidence() -> None:
    scanner_only = build_deterministic_evaluation(
        _context(independence="scanner_only")
    )
    circular = build_deterministic_evaluation(_context(circular=True))

    assert scanner_only.confidence == "medium"
    assert circular.confidence == "medium"
    assert circular.conflicting_evidence


def test_configuration_uncertainty_produces_executable_check() -> None:
    context = _context(
        status="indeterminate",
        configuration="indeterminate",
        complete=True,
    )
    context["deterministic_applicability"]["configuration_evaluation"][
        "unresolved_conditions"
    ] = [{"criteria": "linux"}]

    evaluation = build_deterministic_evaluation(context)

    assert evaluation.verdict == "needs_review"
    assert any("sistema operativo" in check for check in evaluation.analyst_checks)


def test_context_marks_scanner_identity_as_circular() -> None:
    cpe = "cpe:2.3:a:sqlite:sqlite:3.39.1:*:*:*:*:*:*:*"
    finding = SimpleNamespace(
        vulnerability=SimpleNamespace(vulnerability_id="CVE-2026-0001"),
        component=SimpleNamespace(
            name="sqlite",
            version="3.39.1",
            purl=None,
            cpe=cpe,
            included_in_product_build=True,
            included_in_runtime_artifact=True,
            manually_reviewed=False,
            source_evidence=[SimpleNamespace(source_type="external")],
        ),
    )
    deterministic = _deterministic(
        status="applicable",
        identity="compatible",
        version="within_range",
        configuration="satisfied",
        complete=True,
    )
    deterministic["identity_evaluation"]["scanner_candidate_cpes"] = [cpe]

    context = build_assessment_context(
        finding,
        nvd_context={"retrieval_quality": "complete"},
        deterministic_applicability=deterministic,
    )

    assert context["data_quality"]["component_identity_independence"] == "scanner_only"
    assert context["data_quality"]["circular_identity_evidence_risk"] is True


def test_service_reuses_same_fingerprint_bundle_context_and_rules(monkeypatch) -> None:
    project_id = uuid4()
    bundle_id = uuid4()
    finding_id = uuid4()
    existing = object()

    class FakeRepository:
        def __init__(self, db) -> None:
            self.db = db

        def get_for_context(self, **kwargs):
            assert kwargs["project_id"] == project_id
            assert kwargs["fingerprint"] == "f" * 64
            assert kwargs["vulnerability_bundle_id"] == bundle_id
            assert kwargs["rule_version"] == SCA_ASSESSMENT_RULE_VERSION
            assert len(kwargs["context_sha256"]) == 64
            return existing

    finding = SimpleNamespace(
        fingerprint="f" * 64,
        tool_run=SimpleNamespace(
            execution=SimpleNamespace(
                project_id=project_id,
                vulnerability_bundle_id=bundle_id,
            )
        ),
    )
    monkeypatch.setattr(
        service_module,
        "ScaDeterministicAssessmentRepository",
        FakeRepository,
    )
    service = ScaDeterministicAssessmentService(
        SimpleNamespace(),
        settings=SimpleNamespace(),
    )
    monkeypatch.setattr(service, "_get_sca_finding", lambda _: finding)
    monkeypatch.setattr(service, "_build_context", lambda _: {"stable": "context"})

    assert service.evaluate(finding_id=finding_id) is existing


def test_service_requires_stable_fingerprint(monkeypatch) -> None:
    service = ScaDeterministicAssessmentService(
        SimpleNamespace(),
        settings=SimpleNamespace(),
    )
    finding = SimpleNamespace(
        fingerprint=None,
        tool_run=SimpleNamespace(
            execution=SimpleNamespace(project_id=uuid4()),
        ),
    )
    monkeypatch.setattr(service, "_get_sca_finding", lambda _: finding)

    with pytest.raises(ScaAssessmentIdentityError):
        service.evaluate(finding_id=uuid4())


def test_public_contract_exposes_rules_context_and_verified_facts() -> None:
    context = _context()
    evaluation = build_deterministic_evaluation(context)
    value = ScaDeterministicAssessmentRead.model_validate(
        {
            "id": uuid4(),
            "rule_version": SCA_ASSESSMENT_RULE_VERSION,
            "context_sha256": "a" * 64,
            "vulnerability_bundle_id": uuid4(),
            "context_snapshot": context,
            "evaluation": evaluation.model_dump(),
            "created_at": datetime(2026, 6, 14),
        }
    )

    assert value.evaluation.verdict == "probable_true_positive"
    assert value.deterministic_applicability.evaluation_status == "applicable"
    assert value.product_presence.included_in_runtime_artifact is True
    assert value.rule_version == SCA_ASSESSMENT_RULE_VERSION


def test_openapi_exposes_only_the_deterministic_sca_assessment_route() -> None:
    paths = app.openapi()["paths"]
    route = "/api/v1/executions/findings/sca/{finding_id}/deterministic-assessment"

    assert "get" in paths[route]
    assert "/api/v1/executions/findings/sca/{finding_id}/ai-triage" not in paths
