from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import EntityNotFoundError
from app.db.models import AnalysisExecution, Project


class CveMonitorAlertRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def latest_monitor_executions(
        self,
        *,
        project_id: UUID | None = None,
        limit: int = 20,
    ) -> list[AnalysisExecution]:
        if project_id is not None and self.db.get(Project, project_id) is None:
            raise EntityNotFoundError("project", str(project_id))

        filters = [AnalysisExecution.execution_type == "offline_reanalysis"]
        if project_id is not None:
            filters.append(AnalysisExecution.project_id == project_id)

        statement = (
            select(AnalysisExecution)
            .where(*filters)
            .order_by(AnalysisExecution.started_at.desc(), AnalysisExecution.id.desc())
            .limit(limit)
        )
        return list(self.db.scalars(statement).all())
