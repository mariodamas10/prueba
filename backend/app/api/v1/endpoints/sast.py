"""Endpoints de consulta, filtrado y triaje de hallazgos SAST."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.errors import EntityNotFoundError
from app.db.session import get_db
from app.repositories.sast_analytics_repository import SastAnalyticsRepository
from app.repositories.sast_repository import SastRepository
from app.schemas.common import Page
from app.schemas.sast import (
    SastFindingHistoryItem,
    SastFindingRead,
    SastFindingTriageUpdate,
    SastSourceEvidenceRead,
    SastSummary,
)
from app.schemas.ai import AiRecommendationRead
from app.integrations.ollama import OllamaError
from app.services.ai_errors import AiFeatureDisabledError
from app.services.ai_recommendation_service import (
    AiRecommendationService,
    SourceEvidenceUnavailableError,
)
from app.services.source_code_evidence_service import SourceCodeEvidenceService


router = APIRouter(prefix="/executions")


@router.get("/{execution_id}/sast/summary", response_model=SastSummary)
def get_sast_summary(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> SastSummary:
    """Devuelve métricas agregadas SAST para una ejecución."""
    return SastSummary.model_validate(SastAnalyticsRepository(db).get_summary(execution_id))


@router.get("/{execution_id}/findings/sast", response_model=Page[SastFindingRead])
def list_sast_findings(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    severity: str | None = None,
    tool_name: str | None = None,
    rule_id: str | None = None,
    cwe: str | None = None,
    file_path: str | None = None,
    status: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> Page[SastFindingRead]:
    """Lista hallazgos SAST con filtros y paginación controlada."""
    items, total = SastRepository(db).list_findings(
        execution_id=execution_id,
        page=page,
        page_size=page_size,
        severity=severity,
        tool_name=tool_name,
        rule_id=rule_id,
        cwe=cwe,
        file_path=file_path,
        status=status,
    )
    return Page[SastFindingRead](
        items=[SastFindingRead.model_validate(item) for item in items],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.patch("/findings/sast/{finding_id}/triage", response_model=SastFindingRead)
def update_sast_finding_triage(
    finding_id: UUID,
    payload: SastFindingTriageUpdate,
    db: Annotated[Session, Depends(get_db)],
) -> SastFindingRead:
    """Actualiza el estado revisado de un hallazgo SAST por fingerprint."""
    try:
        item = SastRepository(db).update_triage(
            finding_id=finding_id,
            status=payload.status,
            comment=payload.comment,
            reviewed_by=payload.reviewed_by,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return SastFindingRead.model_validate(item)


@router.get("/findings/sast/{finding_id}/history", response_model=list[SastFindingHistoryItem])
def get_sast_finding_history(
    finding_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> list[SastFindingHistoryItem]:
    """Devuelve la evolución histórica de un hallazgo SAST correlacionado."""
    return [
        SastFindingHistoryItem.model_validate(item)
        for item in SastRepository(db).finding_history(finding_id)
    ]


@router.get(
    "/findings/sast/{finding_id}/locations/{location_id}/source-evidence",
    response_model=SastSourceEvidenceRead,
)
def get_sast_location_source_evidence(
    finding_id: UUID,
    location_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> SastSourceEvidenceRead:
    """Devuelve evidencia SAST volátil recuperada desde GitLab en el commit analizado."""
    try:
        evidence = SourceCodeEvidenceService(
            db,
            settings=settings,
            context_lines=settings.gitlab_source_context_lines,
        ).sast_location_evidence(
            finding_id=finding_id,
            location_id=location_id,
        )
    except EntityNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return SastSourceEvidenceRead.model_validate(evidence)


@router.get(
    "/findings/sast/{finding_id}/locations/{location_id}/ai-recommendation",
    response_model=AiRecommendationRead,
)
def get_sast_ai_recommendation(
    finding_id: UUID,
    location_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AiRecommendationRead:
    """Devuelve la recomendación IA más reciente para una ubicación SAST."""
    item = AiRecommendationService(db, settings=settings).latest(
        finding_id=finding_id,
        location_id=location_id,
    )
    if item is None:
        raise HTTPException(status_code=404, detail="AI recommendation not found")
    return AiRecommendationRead.model_validate(item)


@router.post(
    "/findings/sast/{finding_id}/locations/{location_id}/ai-recommendation",
    response_model=AiRecommendationRead,
    status_code=201,
)
def generate_sast_ai_recommendation(
    finding_id: UUID,
    location_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AiRecommendationRead:
    """Genera una recomendación local, estructurada y revisable para un hallazgo SAST."""
    try:
        item = AiRecommendationService(db, settings=settings).generate(
            finding_id=finding_id,
            location_id=location_id,
        )
    except AiFeatureDisabledError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except SourceEvidenceUnavailableError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OllamaError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return AiRecommendationRead.model_validate(item)
