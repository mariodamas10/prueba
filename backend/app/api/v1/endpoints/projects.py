"""Endpoints de proyectos, ejecuciones y componentes manuales."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.execution_repository import ExecutionRepository
from app.repositories.manual_component_repository import ManualComponentRepository
from app.repositories.project_repository import ProjectRepository
from app.schemas.execution import ProjectExecutionRead, VulnerabilityBundleBasic
from app.schemas.manual_component import (
    ManualComponentCreate,
    ManualComponentExport,
    ManualComponentOverlap,
    ManualComponentRead,
    ManualComponentUpdate,
)
from app.schemas.project import ProjectRead


router = APIRouter(prefix="/projects")


@router.get("", response_model=list[ProjectRead])
def list_projects(db: Annotated[Session, Depends(get_db)]) -> list[ProjectRead]:
    projects = ProjectRepository(db).list_projects()
    return [ProjectRead.model_validate(project) for project in projects]


@router.get("/by-name/{project_name}/manual-components/cyclonedx", response_model=ManualComponentExport)
def export_manual_components_by_project_name(
    project_name: str,
    db: Annotated[Session, Depends(get_db)],
) -> ManualComponentExport:
    manifest = ManualComponentRepository(db).export_cyclonedx_by_project_name(project_name)
    return ManualComponentExport.model_validate(manifest)


@router.get("/{project_id}", response_model=ProjectRead)
def get_project(
    project_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> ProjectRead:
    project = ProjectRepository(db).get_project(project_id)
    return ProjectRead.model_validate(project)


@router.get("/{project_id}/vulnerability-bundle/latest", response_model=VulnerabilityBundleBasic | None)
def get_latest_vulnerability_bundle(
    project_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> VulnerabilityBundleBasic | None:
    bundle = ExecutionRepository(db).get_latest_vulnerability_bundle(project_id)
    return VulnerabilityBundleBasic.model_validate(bundle) if bundle else None


@router.get("/{project_id}/manual-components", response_model=list[ManualComponentRead])
def list_manual_components(
    project_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    enabled: bool | None = Query(default=None),
) -> list[ManualComponentRead]:
    components = ManualComponentRepository(db).list_components(project_id, enabled=enabled)
    return [ManualComponentRead.model_validate(component) for component in components]


@router.post("/{project_id}/manual-components/overlap", response_model=ManualComponentOverlap)
def check_manual_component_overlap(
    project_id: UUID,
    payload: ManualComponentCreate,
    db: Annotated[Session, Depends(get_db)],
) -> ManualComponentOverlap:
    try:
        overlap = ManualComponentRepository(db).find_latest_execution_overlap(
            project_id,
            payload.model_dump(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ManualComponentOverlap.model_validate(overlap)


@router.post("/{project_id}/manual-components", response_model=ManualComponentRead)
def create_manual_component(
    project_id: UUID,
    payload: ManualComponentCreate,
    db: Annotated[Session, Depends(get_db)],
) -> ManualComponentRead:
    try:
        component = ManualComponentRepository(db).create_component(
            project_id,
            payload.model_dump(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ManualComponentRead.model_validate(component)


@router.patch("/{project_id}/manual-components/{component_id}", response_model=ManualComponentRead)
def update_manual_component(
    project_id: UUID,
    component_id: UUID,
    payload: ManualComponentUpdate,
    db: Annotated[Session, Depends(get_db)],
) -> ManualComponentRead:
    try:
        component = ManualComponentRepository(db).update_component(
            project_id,
            component_id,
            payload.model_dump(exclude_unset=True),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ManualComponentRead.model_validate(component)


@router.delete("/{project_id}/manual-components/{component_id}", status_code=204)
def delete_manual_component(
    project_id: UUID,
    component_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    ManualComponentRepository(db).delete_component(project_id, component_id)
    return Response(status_code=204)


@router.get("/{project_id}/manual-components/cyclonedx", response_model=ManualComponentExport)
def export_manual_components(
    project_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> ManualComponentExport:
    manifest = ManualComponentRepository(db).export_cyclonedx(project_id)
    return ManualComponentExport.model_validate(manifest)


@router.get("/{project_id}/executions", response_model=list[ProjectExecutionRead])
def list_project_executions(
    project_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> list[ProjectExecutionRead]:
    executions = ExecutionRepository(db).list_project_executions(project_id)
    return [ProjectExecutionRead.model_validate(execution) for execution in executions]
