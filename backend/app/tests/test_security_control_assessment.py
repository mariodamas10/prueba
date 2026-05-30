from uuid import uuid4

from app.security_controls.assessment import (
    ControlAssessmentOverride,
    build_security_control_audit,
)
from app.security_controls.evaluators.base import ControlEvaluationResult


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


def test_security_control_audit_keeps_non_manual_controls_as_mockups() -> None:
    audit = build_security_control_audit(_execution())
    controls = [item for category in audit["categories"] for item in category["controls"]]

    mocked = [control for control in controls if control["status_source"] == "mock"]
    manual_pending = [
        control
        for control in controls
        if control["control_type"] == "manual" and control["status"] == "not_evaluated"
    ]

    assert mocked
    assert all(control["control_type"] != "manual" for control in mocked)
    assert manual_pending
    assert audit["summary"]["mocked_controls"] == len(mocked)


def test_security_control_audit_uses_automatic_evaluation_results() -> None:
    audit = build_security_control_audit(
        _execution(),
        automatic_results=[
            ControlEvaluationResult(
                control_id="CTL-HAR-01",
                status="not_fulfilled",
                source="automatic",
                rationale="No hay resultados de hardening/checksec.",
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
