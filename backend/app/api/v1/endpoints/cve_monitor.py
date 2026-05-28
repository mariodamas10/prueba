from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.cve_monitor_repository import CveMonitorRepository
from app.schemas.cve_monitor import CveMonitorRead


router = APIRouter(prefix="/projects")


@router.get("/{project_id}/cve-monitor/latest", response_model=CveMonitorRead)
def get_latest_cve_monitor(
    project_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    severity: str | None = None,
    component: str | None = None,
    vulnerability_id: str | None = None,
    detection_phase: str | None = None,
    product_impact: bool | None = None,
    included_in_product_build: bool | None = None,
    included_in_runtime_artifact: bool | None = None,
    status: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> CveMonitorRead:
    monitor = CveMonitorRepository(db).latest_monitor(
        project_id=project_id,
        page=page,
        page_size=page_size,
        severity=severity,
        component=component,
        vulnerability_id=vulnerability_id,
        detection_phase=detection_phase,
        product_impact=product_impact,
        included_in_product_build=included_in_product_build,
        included_in_runtime_artifact=included_in_runtime_artifact,
        status=status,
    )
    if monitor is None:
        raise HTTPException(
            status_code=404,
            detail="No offline_reanalysis execution exists for this project.",
        )
    return CveMonitorRead.model_validate(monitor)
