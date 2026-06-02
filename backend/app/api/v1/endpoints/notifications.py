"""Endpoints de notificaciones y avisos de seguridad."""

import json
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from starlette.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.notifications import NotificationEventRead, SecurityNotificationRead
from app.services.cve_monitor_alert_service import CveMonitorAlertService
from app.services.notification_event_bus import notification_event_bus


router = APIRouter(prefix="/notifications")


@router.get("/security-alerts", response_model=list[SecurityNotificationRead])
def list_security_alerts(
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=20, ge=1, le=100),
) -> list[SecurityNotificationRead]:
    alerts = CveMonitorAlertService(db).list_alerts(limit=limit)
    return [SecurityNotificationRead.model_validate(alert) for alert in alerts]


@router.get("", response_model=list[NotificationEventRead])
def list_notifications(
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=100, ge=1, le=200),
) -> list[NotificationEventRead]:
    events = notification_event_bus.snapshot(limit=limit)
    security_alerts = [
        _security_alert_to_event(alert)
        for alert in CveMonitorAlertService(db).list_alerts(limit=limit)
    ]
    merged = {event.id: event for event in [*security_alerts, *events]}
    return sorted(
        merged.values(),
        key=lambda event: event.created_at,
        reverse=True,
    )[:limit]


@router.get("/stream")
async def stream_notifications() -> StreamingResponse:
    async def event_stream():
        async for event in notification_event_bus.subscribe():
            payload = event.model_dump(mode="json")
            yield f"data: {json.dumps(payload)}\n\n"

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache"},
    )


def _security_alert_to_event(alert: dict) -> NotificationEventRead:
    return NotificationEventRead(
        id=alert["id"],
        source="security",
        kind=alert["kind"],
        tone="bad" if alert["severity"] == "critical" else "warning",
        title=alert["title"],
        message=alert["message"],
        created_at=alert["created_at"],
        project_id=alert["project_id"],
        execution_id=alert["execution_id"],
        trigger_type=alert["trigger_type"],
        severity=alert["severity"],
        route=alert["route"],
        counts=alert["counts"],
        cves=alert["cves"],
        payload={"filters": alert["filters"]},
    )
