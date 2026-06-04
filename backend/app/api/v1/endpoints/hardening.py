"""Endpoints de resultados de hardening binario."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.hardening_repository import HardeningRepository
from app.schemas.common import Page
from app.schemas.hardening import HardeningResultRead, HardeningSummary


router = APIRouter(prefix="/executions")


@router.get("/{execution_id}/hardening/summary", response_model=HardeningSummary)
def get_hardening_summary(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> HardeningSummary:
    return HardeningSummary.model_validate(HardeningRepository(db).get_summary(execution_id))


@router.get("/{execution_id}/hardening/results", response_model=Page[HardeningResultRead])
def list_hardening_results(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    binary: str | None = None,
    passed: bool | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> Page[HardeningResultRead]:
    items, total = HardeningRepository(db).list_results(
        execution_id=execution_id,
        page=page,
        page_size=page_size,
        binary=binary,
        passed=passed,
    )
    return Page[HardeningResultRead](
        items=[HardeningResultRead.model_validate(item) for item in items],
        page=page,
        page_size=page_size,
        total=total,
    )
