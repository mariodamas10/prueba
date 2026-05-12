from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.sbom_repository import SbomRepository
from app.schemas.common import Page
from app.schemas.sbom import SbomComponentRead, SbomSummary


router = APIRouter(prefix="/executions")


@router.get("/{execution_id}/sbom/summary", response_model=SbomSummary)
def get_sbom_summary(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> SbomSummary:
    return SbomSummary.model_validate(SbomRepository(db).summary(execution_id))


@router.get("/{execution_id}/sbom/components", response_model=Page[SbomComponentRead])
def list_sbom_components(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    name: str | None = None,
    component_role: str | None = None,
    included_in_product_build: bool | None = None,
    included_in_runtime_artifact: bool | None = None,
    review_status: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> Page[SbomComponentRead]:
    items, total = SbomRepository(db).list_components(
        execution_id=execution_id,
        page=page,
        page_size=page_size,
        name=name,
        component_role=component_role,
        included_in_product_build=included_in_product_build,
        included_in_runtime_artifact=included_in_runtime_artifact,
        review_status=review_status,
    )
    return Page[SbomComponentRead](
        items=[SbomComponentRead.model_validate(item) for item in items],
        page=page,
        page_size=page_size,
        total=total,
    )
