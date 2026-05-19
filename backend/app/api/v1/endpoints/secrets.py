from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.secret_repository import SecretRepository
from app.schemas.common import Page
from app.schemas.secrets import SecretFindingRead, SecretSummary


router = APIRouter(prefix="/executions")


@router.get("/{execution_id}/secrets/summary", response_model=SecretSummary)
def get_secret_summary(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> SecretSummary:
    return SecretSummary.model_validate(SecretRepository(db).get_summary(execution_id))


@router.get("/{execution_id}/findings/secrets", response_model=Page[SecretFindingRead])
def list_secret_findings(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    detector: str | None = None,
    rule_id: str | None = None,
    file_path: str | None = None,
    redaction_state: str | None = None,
    status: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> Page[SecretFindingRead]:
    items, total = SecretRepository(db).list_findings(
        execution_id=execution_id,
        page=page,
        page_size=page_size,
        detector=detector,
        rule_id=rule_id,
        file_path=file_path,
        redaction_state=redaction_state,
        status=status,
    )
    return Page[SecretFindingRead](
        items=[SecretFindingRead.model_validate(item) for item in items],
        page=page,
        page_size=page_size,
        total=total,
    )
