from uuid import UUID

import pytest
from sqlalchemy.dialects import postgresql
from sqlalchemy.sql import Select

from app.repositories.security_control_manual_assessment_repository import (
    SecurityControlManualAssessmentRepository,
)
from app.schemas.security_controls import SecurityControlManualAssessmentUpsert


PROJECT_ID = UUID("0f056859-1995-4137-8b39-a64a227e05a3")


def _compile(statement: Select) -> str:
    return str(
        statement.compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )


def test_security_control_manual_assessment_query_is_project_scoped() -> None:
    sql = _compile(SecurityControlManualAssessmentRepository._base_statement(PROJECT_ID))

    assert (
        "security_control_manual_assessment.project_id = "
        "'0f056859-1995-4137-8b39-a64a227e05a3'"
    ) in sql
    assert "security_control_manual_assessment.catalog_version = '4.0.0'" in sql
    assert "ORDER BY security_control_manual_assessment.control_id" in sql
    assert "execution_id" not in sql


def test_security_control_manual_assessment_rejects_non_manual_control() -> None:
    payload = SecurityControlManualAssessmentUpsert(
        control_id="CTL-SAST-01",
        status="fulfilled",
    )

    with pytest.raises(ValueError, match="not a manual security control"):
        SecurityControlManualAssessmentRepository._normalize_payload(payload)


def test_security_control_manual_assessment_rejects_status_not_defined_for_control() -> None:
    payload = SecurityControlManualAssessmentUpsert(
        control_id="CTL-GOV-01",
        status="not_applicable",
    )

    with pytest.raises(ValueError, match="not valid for this manual security control"):
        SecurityControlManualAssessmentRepository._normalize_payload(payload)


def test_security_control_manual_assessment_normalizes_manual_payload() -> None:
    payload = SecurityControlManualAssessmentUpsert(
        control_id=" ctl-gov-01 ",
        status="partial",
        reviewer_comment="  Falta revisar superficie OTA  ",
        reviewed_by="  auditor  ",
    )

    normalized = SecurityControlManualAssessmentRepository._normalize_payload(payload)

    assert normalized == {
        "control_id": "CTL-GOV-01",
        "status": "partial",
        "reviewer_comment": "Falta revisar superficie OTA",
        "reviewed_by": "auditor",
    }
