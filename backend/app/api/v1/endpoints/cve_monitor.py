"""Endpoints de monitorización CVE y descarga de informes comparativos."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.cve_monitor_repository import CveMonitorRepository
from app.repositories.execution_repository import ExecutionRepository
from app.reports.cve_monitor_report import (
    build_cve_monitor_report_filename,
    build_cve_monitor_report_pdf,
)
from app.schemas.cve_monitor import CveMonitorRead, CveMonitorRunRead
from app.schemas.notifications import SecurityNotificationRead
from app.services.cve_monitor_alert_service import CveMonitorAlertService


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


@router.get("/{project_id}/cve-monitor/executions", response_model=list[CveMonitorRunRead])
def list_cve_monitor_executions(
    project_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=20, ge=1, le=100),
) -> list[CveMonitorRunRead]:
    runs = CveMonitorRepository(db).monitor_executions(project_id=project_id, limit=limit)
    return [CveMonitorRunRead.model_validate(run) for run in runs]


@router.get("/{project_id}/cve-monitor/alerts", response_model=list[SecurityNotificationRead])
def list_cve_monitor_alerts(
    project_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=20, ge=1, le=100),
) -> list[SecurityNotificationRead]:
    alerts = CveMonitorAlertService(db).list_alerts(project_id=project_id, limit=limit)
    return [SecurityNotificationRead.model_validate(alert) for alert in alerts]


@router.get("/{project_id}/cve-monitor/latest/report.pdf", response_class=Response)
def download_latest_cve_monitor_report(
    project_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    return _build_monitor_report_response(db, project_id, monitor_execution_id=None)


@router.get("/{project_id}/cve-monitor/{monitor_execution_id}", response_model=CveMonitorRead)
def get_cve_monitor_execution(
    project_id: UUID,
    monitor_execution_id: UUID,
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
    monitor = CveMonitorRepository(db).monitor_for_execution(
        project_id=project_id,
        monitor_execution_id=monitor_execution_id,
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
            detail="The requested offline_reanalysis execution does not exist for this project.",
        )
    return CveMonitorRead.model_validate(monitor)


@router.get("/{project_id}/cve-monitor/{monitor_execution_id}/report.pdf", response_class=Response)
def download_cve_monitor_report(
    project_id: UUID,
    monitor_execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    return _build_monitor_report_response(
        db,
        project_id,
        monitor_execution_id=monitor_execution_id,
    )


def _build_monitor_report_response(
    db: Session,
    project_id: UUID,
    monitor_execution_id: UUID | None,
) -> Response:
    try:
        repository = CveMonitorRepository(db)
        monitor = (
            repository.monitor_for_execution(
                project_id=project_id,
                monitor_execution_id=monitor_execution_id,
                page=1,
                page_size=1,
            )
            if monitor_execution_id
            else repository.latest_monitor(project_id=project_id, page=1, page_size=1)
        )
        if monitor is None:
            raise HTTPException(
                status_code=404,
                detail="No offline_reanalysis execution exists for this project.",
            )
        pdf = build_cve_monitor_report_pdf(db, project_id, monitor_execution_id)
        execution = ExecutionRepository(db).get_execution_detail(monitor["monitor_execution"]["id"])
        filename = build_cve_monitor_report_filename(execution)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={
            "Access-Control-Expose-Headers": "Content-Disposition",
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )
