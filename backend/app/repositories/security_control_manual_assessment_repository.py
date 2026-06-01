from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from app.core.errors import EntityNotFoundError
from app.db.models import (
    SECURITY_CONTROL_STATUSES,
    Project,
    SecurityControlManualAssessment,
)
from app.schemas.security_controls import SecurityControlManualAssessmentUpsert
from app.security_controls.assessment import ControlAssessmentOverride
from app.security_controls.catalog import CONTROLS


CATALOG_VERSION = "4.0.0"
CONTROL_BY_ID = {control.id: control for control in CONTROLS}
MANUAL_CONTROL_IDS = {
    control_id
    for control_id, control in CONTROL_BY_ID.items()
    if control.control_type == "manual"
}


class SecurityControlManualAssessmentRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_assessments(
        self,
        project_id: UUID,
        catalog_version: str = CATALOG_VERSION,
    ) -> list[SecurityControlManualAssessment]:
        self._ensure_project(project_id)
        return list(self.db.scalars(self._base_statement(project_id, catalog_version)).all())

    def list_overrides(
        self,
        project_id: UUID,
        catalog_version: str = CATALOG_VERSION,
    ) -> list[ControlAssessmentOverride]:
        return [
            _assessment_to_override(assessment)
            for assessment in self.list_assessments(project_id, catalog_version)
        ]

    def bulk_upsert(
        self,
        project_id: UUID,
        payloads: list[SecurityControlManualAssessmentUpsert],
        catalog_version: str = CATALOG_VERSION,
    ) -> list[SecurityControlManualAssessment]:
        self._ensure_project(project_id)
        existing = {
            assessment.control_id: assessment
            for assessment in self.list_assessments(project_id, catalog_version)
        }
        now = datetime.now(timezone.utc)
        saved: list[SecurityControlManualAssessment] = []

        for payload in payloads:
            data = self._normalize_payload(payload)
            assessment = existing.get(data["control_id"])
            if assessment is None:
                assessment = SecurityControlManualAssessment(
                    id=uuid4(),
                    project_id=project_id,
                    catalog_version=catalog_version,
                    control_id=data["control_id"],
                    created_at=now,
                    **{key: value for key, value in data.items() if key != "control_id"},
                )
                self.db.add(assessment)
            else:
                for field, value in data.items():
                    if field != "control_id":
                        setattr(assessment, field, value)
            assessment.reviewed_at = now
            assessment.updated_at = now
            saved.append(assessment)

        self.db.commit()
        for assessment in saved:
            self.db.refresh(assessment)
        return sorted(saved, key=lambda item: item.control_id)

    def delete_assessment(
        self,
        project_id: UUID,
        control_id: str,
        catalog_version: str = CATALOG_VERSION,
    ) -> None:
        assessment = self.db.scalar(
            select(SecurityControlManualAssessment).where(
                SecurityControlManualAssessment.project_id == project_id,
                SecurityControlManualAssessment.catalog_version == catalog_version,
                SecurityControlManualAssessment.control_id == control_id,
            )
        )
        if assessment is None:
            raise EntityNotFoundError("security_control_manual_assessment", control_id)
        self.db.delete(assessment)
        self.db.commit()

    @staticmethod
    def _base_statement(
        project_id: UUID,
        catalog_version: str = CATALOG_VERSION,
    ) -> Select[tuple[SecurityControlManualAssessment]]:
        return (
            select(SecurityControlManualAssessment)
            .where(
                SecurityControlManualAssessment.project_id == project_id,
                SecurityControlManualAssessment.catalog_version == catalog_version,
            )
            .order_by(SecurityControlManualAssessment.control_id)
        )

    def _ensure_project(self, project_id: UUID) -> Project:
        project = self.db.get(Project, project_id)
        if project is None:
            raise EntityNotFoundError("project", str(project_id))
        return project

    @staticmethod
    def _normalize_payload(payload: SecurityControlManualAssessmentUpsert) -> dict:
        control_id = payload.control_id.strip().upper()
        if control_id not in MANUAL_CONTROL_IDS:
            raise ValueError("control_id is not a manual security control")
        if payload.status not in SECURITY_CONTROL_STATUSES:
            raise ValueError("invalid security control status")
        if payload.status != "not_evaluated" and payload.status not in CONTROL_BY_ID[control_id].criteria:
            raise ValueError("status is not valid for this manual security control")
        return {
            "control_id": control_id,
            "status": payload.status,
            "reviewer_comment": _normalize_optional(payload.reviewer_comment),
            "reviewed_by": _normalize_optional(payload.reviewed_by),
        }


def _assessment_to_override(
    assessment: SecurityControlManualAssessment,
) -> ControlAssessmentOverride:
    return ControlAssessmentOverride(
        control_id=assessment.control_id,
        status=assessment.status,
        reviewer_comment=assessment.reviewer_comment,
        reviewer=assessment.reviewed_by,
    )


def _normalize_optional(value: object) -> str | None:
    if value is None:
        return None
    normalized = str(value).strip()
    return normalized or None
