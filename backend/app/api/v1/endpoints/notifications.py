"""Endpoints de avisos de seguridad derivados de la base de datos."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.notifications import SecurityNotificationRead
from app.services.cve_monitor_alert_service import CveMonitorAlertService


router = APIRouter(prefix="/notifications")


@router.get("/security-alerts", response_model=list[SecurityNotificationRead])
def list_security_alerts(
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=20, ge=1, le=100),
) -> list[SecurityNotificationRead]:
    alerts = CveMonitorAlertService(db).list_alerts(limit=limit)
    return [SecurityNotificationRead.model_validate(alert) for alert in alerts]
