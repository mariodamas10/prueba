"""Endpoints de detalle de ejecuciones, tool runs y artefactos."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.execution_repository import ExecutionRepository
from app.schemas.execution import ArtifactRead, ExecutionDetail, ToolRunRead


router = APIRouter(prefix="/executions")


@router.get("/{execution_id}", response_model=ExecutionDetail)
def get_execution(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> ExecutionDetail:
    execution = ExecutionRepository(db).get_execution_detail(execution_id)
    return ExecutionDetail.model_validate(execution)


@router.get("/{execution_id}/tools", response_model=list[ToolRunRead])
def list_execution_tools(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> list[ToolRunRead]:
    tool_runs = ExecutionRepository(db).list_tool_runs(execution_id)
    return [ToolRunRead.model_validate(tool_run) for tool_run in tool_runs]


@router.get("/{execution_id}/artifacts", response_model=list[ArtifactRead])
def list_execution_artifacts(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> list[ArtifactRead]:
    artifacts = ExecutionRepository(db).list_artifacts(execution_id)
    return [ArtifactRead.model_validate(artifact) for artifact in artifacts]
