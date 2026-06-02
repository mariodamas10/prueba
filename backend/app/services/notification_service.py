from __future__ import annotations

import logging
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models import AnalysisExecution
from app.db.session import SessionLocal
from app.schemas.notifications import JenkinsCompletedEventCreate, NotificationEventRead
from app.services.cve_monitor_alert_service import CveMonitorAlertService
from app.services.gitlab_issue_sync_service import GitLabIssueSyncService
from app.services.notification_event_bus import notification_event_bus


logger = logging.getLogger(__name__)


class NotificationService:
    def __init__(self, db: Session, settings: Settings | None = None) -> None:
        self.db = db
        self.settings = settings or get_settings()

    async def publish_jenkins_completed(
        self,
        payload: JenkinsCompletedEventCreate,
    ) -> list[NotificationEventRead]:
        events = [self._pipeline_event(payload)]
        execution = self._resolve_execution(payload)
        if execution and execution.execution_type == "offline_reanalysis":
            alerts = CveMonitorAlertService(self.db).list_alerts_for_execution(execution)
            events.extend(self._security_event(alert) for alert in alerts)

        for event in events:
            await notification_event_bus.publish(event)
        return events

    def _resolve_execution(
        self,
        payload: JenkinsCompletedEventCreate,
    ) -> AnalysisExecution | None:
        if payload.execution_id is None:
            return None
        execution = self.db.get(AnalysisExecution, payload.execution_id)
        if execution is None:
            return None
        if payload.project_id is not None and execution.project_id != payload.project_id:
            return None
        return execution

    def _sync_gitlab_issues(self, execution: AnalysisExecution) -> None:
        try:
            result = GitLabIssueSyncService.from_settings(
                self.db,
                self.settings,
            ).sync_for_execution(execution)
        except Exception as exc:  # pragma: no cover - defensive boundary around external IO
            logger.warning(
                "GitLab issue sync failed for offline reanalysis %s: %s",
                execution.id,
                exc,
            )
            return

        if result.created or result.reused or result.skipped:
            logger.info(
                "GitLab issue sync completed for execution %s (%s): "
                "created=%s reused=%s skipped=%s",
                execution.id,
                execution.execution_type,
                result.created,
                result.reused,
                result.skipped,
            )

    @staticmethod
    def _pipeline_event(payload: JenkinsCompletedEventCreate) -> NotificationEventRead:
        result = payload.result.upper()
        ok = result == "SUCCESS"
        build = f" #{payload.build_number}" if payload.build_number is not None else ""
        title = "Job de Jenkins finalizado" if ok else "Job de Jenkins terminado con incidencias"
        message = payload.message or f"{payload.jenkins_job_name}{build}: {result}"

        return NotificationEventRead(
            id=f"pipeline:{payload.jenkins_job_name}:{payload.build_number or 'latest'}:{result}",
            source="pipeline",
            kind="pipeline_finished" if ok else "pipeline_failed",
            tone="ok" if ok else "bad",
            title=title,
            message=message,
            created_at=datetime.now(timezone.utc),
            project_id=payload.project_id,
            execution_id=payload.execution_id,
            trigger_type=payload.trigger_type,
            url=payload.build_url,
            payload={
                "job_key": payload.job_key,
                "jenkins_job_name": payload.jenkins_job_name,
                "build_number": payload.build_number,
                "result": result,
                "duration_seconds": payload.duration_seconds,
            },
        )

    @staticmethod
    def _security_event(alert: dict) -> NotificationEventRead:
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


def sync_gitlab_issues_for_execution(
    execution_id: UUID,
    *,
    project_id: UUID | None,
    settings: Settings | None = None,
) -> None:
    settings = settings or get_settings()
    with SessionLocal() as db:
        execution = db.get(AnalysisExecution, execution_id)
        if execution is None:
            logger.warning("GitLab issue sync skipped: execution %s was not found", execution_id)
            return
        if project_id is not None and execution.project_id != project_id:
            logger.warning(
                "GitLab issue sync skipped: execution %s does not belong to project %s",
                execution_id,
                project_id,
            )
            return
        NotificationService(db, settings=settings)._sync_gitlab_issues(execution)
