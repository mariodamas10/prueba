"""Endpoints de detalle de ejecuciones, tool runs y artefactos."""

import logging
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.core.errors import EntityNotFoundError
from app.db.session import get_db
from app.repositories.execution_repository import ExecutionRepository
from app.schemas.execution import (
    ArtifactRead,
    DownloadableEvidenceRead,
    ExecutionDetail,
    ToolRunRead,
)
from app.services.artifact_evidence_service import (
    EvidenceTechnique,
    downloadable_evidence,
    evidence_filename,
    evidence_rule,
    serialize_evidence,
)


router = APIRouter(prefix="/executions")
logger = logging.getLogger(__name__)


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


@router.get("/{execution_id}/evidence", response_model=list[DownloadableEvidenceRead])
def list_downloadable_evidence(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    technique: Annotated[EvidenceTechnique, Query()],
) -> list[DownloadableEvidenceRead]:
    repository = ExecutionRepository(db)
    artifacts = repository.list_artifacts_with_evidence(execution_id)
    return [
        DownloadableEvidenceRead(
            id=artifact.id,
            label=rule.label,
            filename=evidence_filename(artifact),
            artifact_type=artifact.artifact_type,
            tool_name=artifact.tool_run.tool_name,
            size_bytes=artifact.size_bytes,
            sha256=artifact.sha256,
        )
        for artifact, rule in downloadable_evidence(artifacts, technique)
    ]


@router.get("/{execution_id}/evidence/{artifact_id}")
def download_artifact_evidence(
    execution_id: UUID,
    artifact_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    technique: Annotated[EvidenceTechnique, Query()],
) -> Response:
    artifact = ExecutionRepository(db).get_artifact_with_evidence(execution_id, artifact_id)
    if evidence_rule(artifact.logical_name, technique) is None:
        raise EntityNotFoundError("artifact_evidence", str(artifact_id))

    try:
        body, media_type = serialize_evidence(artifact.evidence or {})
    except ValueError:
        raise EntityNotFoundError("artifact_evidence", str(artifact_id)) from None

    filename = evidence_filename(artifact)
    logger.info(
        "artifact_evidence_download execution_id=%s artifact_id=%s technique=%s",
        execution_id,
        artifact_id,
        technique,
    )
    return Response(
        content=body,
        media_type=media_type,
        headers={
            "Access-Control-Expose-Headers": "Content-Disposition",
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )
