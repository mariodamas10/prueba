from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import EntityNotFoundError
from app.db.models import Project


class ProjectRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_projects(self) -> list[Project]:
        statement = select(Project).order_by(Project.name)
        return list(self.db.scalars(statement).all())

    def get_project(self, project_id: UUID) -> Project:
        project = self.db.get(Project, project_id)
        if project is None:
            raise EntityNotFoundError("project", str(project_id))
        return project
