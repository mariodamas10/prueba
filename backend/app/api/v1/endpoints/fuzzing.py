"""Endpoints de campañas libFuzzer, métricas y crashes."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.fuzzing_repository import FuzzingRepository
from app.schemas.common import Page
from app.schemas.fuzzing import FuzzingCrashRead, FuzzingResultRead, FuzzingSummary


router = APIRouter(prefix="/executions")

DEFAULT_PAGE = 1
DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200


@router.get("/{execution_id}/fuzzing/summary", response_model=FuzzingSummary)
def get_fuzzing_summary(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> FuzzingSummary:
    return FuzzingSummary.model_validate(FuzzingRepository(db).get_summary(execution_id))


@router.get("/{execution_id}/fuzzing/results", response_model=Page[FuzzingResultRead])
def list_fuzzing_results(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    harness: str | None = None,
    status: str | None = None,
    page: int = Query(default=DEFAULT_PAGE, ge=DEFAULT_PAGE),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=DEFAULT_PAGE, le=MAX_PAGE_SIZE),
) -> Page[FuzzingResultRead]:
    items, total = FuzzingRepository(db).list_results(
        execution_id=execution_id,
        page=page,
        page_size=page_size,
        harness=harness,
        status=status,
    )
    return Page[FuzzingResultRead](
        items=[FuzzingResultRead.model_validate(item) for item in items],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.get("/{execution_id}/fuzzing/crashes", response_model=Page[FuzzingCrashRead])
def list_fuzzing_crashes(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=DEFAULT_PAGE, ge=DEFAULT_PAGE),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=DEFAULT_PAGE, le=MAX_PAGE_SIZE),
) -> Page[FuzzingCrashRead]:
    items, total = FuzzingRepository(db).list_crashes(
        execution_id=execution_id,
        page=page,
        page_size=page_size,
    )
    return Page[FuzzingCrashRead](
        items=[FuzzingCrashRead.model_validate(item) for item in items],
        page=page,
        page_size=page_size,
        total=total,
    )
