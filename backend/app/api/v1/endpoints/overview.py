"""Endpoint de resumen transversal de una ejecución."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.overview_repository import OverviewRepository
from app.schemas.overview import ExecutionOverview


router = APIRouter(prefix="/executions")


@router.get("/{execution_id}/summary", response_model=ExecutionOverview)
def get_execution_summary(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> ExecutionOverview:
    summary = OverviewRepository(db).get_execution_summary(execution_id)
    return ExecutionOverview.model_validate(summary)
