from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.repositories.execution_repository import ExecutionRepository
from app.repositories.security_control_manual_assessment_repository import (
    SecurityControlManualAssessmentRepository,
)
from app.schemas.security_controls import SecurityControlAssessmentInput
from app.security_controls.assessment import (
    ControlAssessmentOverride,
    build_security_control_audit,
)
from app.security_controls.evaluators.automatic import evaluate_automatic_controls


class SecurityControlRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_audit(
        self,
        execution_id: UUID,
        assessments: list[SecurityControlAssessmentInput] | None = None,
    ) -> dict[str, Any]:
        execution = ExecutionRepository(self.db).get_execution_detail(execution_id)
        persisted_overrides = SecurityControlManualAssessmentRepository(self.db).list_overrides(
            execution["project_id"]
        )
        request_overrides = [_to_override(assessment) for assessment in assessments or []]
        overrides_by_id = {
            override.control_id: override
            for override in [*persisted_overrides, *request_overrides]
        }
        return build_security_control_audit(
            execution,
            overrides=list(overrides_by_id.values()),
            automatic_results=evaluate_automatic_controls(self.db, execution),
        )


def _to_override(assessment: SecurityControlAssessmentInput) -> ControlAssessmentOverride:
    return ControlAssessmentOverride(
        control_id=assessment.control_id,
        status=assessment.status,
        reviewer_comment=assessment.reviewer_comment,
        reviewer=assessment.reviewer,
    )
