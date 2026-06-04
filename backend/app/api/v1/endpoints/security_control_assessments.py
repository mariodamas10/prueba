"""Endpoints de persistencia de evaluaciones manuales de controles."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.security_control_manual_assessment_repository import (
    SecurityControlManualAssessmentRepository,
)
from app.schemas.security_controls import (
    SecurityControlManualAssessmentBulkUpsert,
    SecurityControlManualAssessmentRead,
)


router = APIRouter(prefix="/projects")


@router.get(
    "/{project_id}/security-control-assessments",
    response_model=list[SecurityControlManualAssessmentRead],
)
def list_security_control_manual_assessments(
    project_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> list[SecurityControlManualAssessmentRead]:
    assessments = SecurityControlManualAssessmentRepository(db).list_assessments(project_id)
    return [SecurityControlManualAssessmentRead.model_validate(item) for item in assessments]


@router.put(
    "/{project_id}/security-control-assessments",
    response_model=list[SecurityControlManualAssessmentRead],
)
def bulk_upsert_security_control_manual_assessments(
    project_id: UUID,
    payload: SecurityControlManualAssessmentBulkUpsert,
    db: Annotated[Session, Depends(get_db)],
) -> list[SecurityControlManualAssessmentRead]:
    try:
        assessments = SecurityControlManualAssessmentRepository(db).bulk_upsert(
            project_id,
            payload.assessments,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return [SecurityControlManualAssessmentRead.model_validate(item) for item in assessments]


@router.delete("/{project_id}/security-control-assessments/{control_id}", status_code=204)
def delete_security_control_manual_assessment(
    project_id: UUID,
    control_id: str,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    SecurityControlManualAssessmentRepository(db).delete_assessment(project_id, control_id)
    return Response(status_code=204)

