"""Endpoints de inventario de componentes y vista enriquecida SBOM/SCA."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.component_repository import ComponentRepository
from app.schemas.common import Page
from app.schemas.component import ComponentInventoryItem, ComponentInventorySummary, ComponentRead


router = APIRouter(prefix="/executions")


@router.get("/{execution_id}/components/summary", response_model=ComponentInventorySummary)
def get_components_summary(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> ComponentInventorySummary:
    return ComponentInventorySummary.model_validate(ComponentRepository(db).inventory_summary(execution_id))


@router.get("/{execution_id}/components", response_model=Page[ComponentRead])
def list_components(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    name: str | None = None,
    version: str | None = None,
    purl: str | None = None,
    component_role: str | None = None,
    included_in_product_build: bool | None = None,
    included_in_runtime_artifact: bool | None = None,
    review_status: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> Page[ComponentRead]:
    items, total = ComponentRepository(db).list_components(
        execution_id=execution_id,
        page=page,
        page_size=page_size,
        name=name,
        version=version,
        purl=purl,
        component_role=component_role,
        included_in_product_build=included_in_product_build,
        included_in_runtime_artifact=included_in_runtime_artifact,
        review_status=review_status,
    )
    return Page[ComponentRead](
        items=[ComponentRead.model_validate(item) for item in items],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.get("/{execution_id}/components/enriched", response_model=Page[ComponentInventoryItem])
def list_enriched_components(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    name: str | None = None,
    version: str | None = None,
    purl: str | None = None,
    component_role: str | None = None,
    included_in_product_build: bool | None = None,
    included_in_runtime_artifact: bool | None = None,
    review_status: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> Page[ComponentInventoryItem]:
    items, total = ComponentRepository(db).list_inventory_items(
        execution_id=execution_id,
        page=page,
        page_size=page_size,
        name=name,
        version=version,
        purl=purl,
        component_role=component_role,
        included_in_product_build=included_in_product_build,
        included_in_runtime_artifact=included_in_runtime_artifact,
        review_status=review_status,
    )
    return Page[ComponentInventoryItem](
        items=[ComponentInventoryItem.model_validate(item) for item in items],
        page=page,
        page_size=page_size,
        total=total,
    )
