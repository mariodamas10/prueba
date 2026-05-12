from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.execution_repository import ExecutionRepository
from app.repositories.project_repository import ProjectRepository
from app.schemas.execution import ProjectExecutionRead
from app.schemas.project import ProjectRead


router = APIRouter(prefix="/projects")


@router.get("", response_model=list[ProjectRead])
def list_projects(db: Annotated[Session, Depends(get_db)]) -> list[ProjectRead]:
    projects = ProjectRepository(db).list_projects()
    return [ProjectRead.model_validate(project) for project in projects]


@router.get("/{project_id}", response_model=ProjectRead)
def get_project(
    project_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> ProjectRead:
    project = ProjectRepository(db).get_project(project_id)
    return ProjectRead.model_validate(project)


@router.get("/{project_id}/executions", response_model=list[ProjectExecutionRead])
def list_project_executions(
    project_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> list[ProjectExecutionRead]:
    executions = ExecutionRepository(db).list_project_executions(project_id)
    return [ProjectExecutionRead.model_validate(execution) for execution in executions]
