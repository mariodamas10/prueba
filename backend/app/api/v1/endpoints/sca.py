"""Endpoints de consulta, filtrado, detalle y triage de hallazgos SCA."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.integrations.ollama import OllamaError
from app.repositories.sca_analytics_repository import ScaAnalyticsRepository
from app.repositories.sca_repository import ScaRepository
from app.schemas.ai import AiTriageAssessmentRead
from app.schemas.common import Page
from app.schemas.sca import (
    ScaFindingHistoryItem,
    ScaFindingRead,
    ScaFindingTriageUpdate,
    ScaSummary,
)
from app.services.ai_errors import AiFeatureDisabledError, AiTriageIdentityError
from app.services.ai_triage_service import AiTriageService


router = APIRouter(prefix="/executions")


@router.get("/{execution_id}/sca/summary", response_model=ScaSummary)
def get_sca_summary(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> ScaSummary:
    """Devuelve métricas agregadas SCA para una ejecución."""
    return ScaSummary.model_validate(ScaAnalyticsRepository(db).get_summary(execution_id))


@router.get("/{execution_id}/findings/sca", response_model=Page[ScaFindingRead])
def list_sca_findings(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    severity: str | None = None,
    component: str | None = None,
    vulnerability_id: str | None = None,
    detection_phase: str | None = None,
    product_impact: bool | None = None,
    included_in_product_build: bool | None = None,
    included_in_runtime_artifact: bool | None = None,
    status: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> Page[ScaFindingRead]:
    """Lista hallazgos SCA con filtros de severidad, componente e impacto."""
    items, total = ScaRepository(db).list_findings(
        execution_id=execution_id,
        page=page,
        page_size=page_size,
        severity=severity,
        component=component,
        vulnerability_id=vulnerability_id,
        detection_phase=detection_phase,
        product_impact=product_impact,
        included_in_product_build=included_in_product_build,
        included_in_runtime_artifact=included_in_runtime_artifact,
        status=status,
    )
    return Page[ScaFindingRead](
        items=[ScaFindingRead.model_validate(item) for item in items],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.get("/findings/sca/{finding_id}", response_model=ScaFindingRead)
def get_sca_finding(
    finding_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> ScaFindingRead:
    """Devuelve el detalle enriquecido de un hallazgo SCA."""
    return ScaFindingRead.model_validate(ScaRepository(db).get_finding(finding_id))


@router.patch("/findings/sca/{finding_id}/triage", response_model=ScaFindingRead)
def update_sca_finding_triage(
    finding_id: UUID,
    payload: ScaFindingTriageUpdate,
    db: Annotated[Session, Depends(get_db)],
) -> ScaFindingRead:
    """Actualiza el estado revisado de un hallazgo SCA por fingerprint."""
    try:
        item = ScaRepository(db).update_triage(
            finding_id=finding_id,
            status=payload.status,
            comment=payload.comment,
            reviewed_by=payload.reviewed_by,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ScaFindingRead.model_validate(item)


@router.get("/findings/sca/{finding_id}/history", response_model=list[ScaFindingHistoryItem])
def get_sca_finding_history(
    finding_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> list[ScaFindingHistoryItem]:
    """Devuelve la evolución histórica de un hallazgo SCA correlacionado."""
    return [
        ScaFindingHistoryItem.model_validate(item)
        for item in ScaRepository(db).finding_history(finding_id)
    ]


@router.get(
    "/findings/sca/{finding_id}/ai-triage",
    response_model=AiTriageAssessmentRead,
)
def get_sca_ai_triage(
    finding_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AiTriageAssessmentRead:
    """Devuelve la evaluacion de triaje IA mas reciente para un hallazgo SCA."""
    try:
        item = AiTriageService(db, settings=settings).latest_sca(finding_id=finding_id)
    except AiTriageIdentityError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if item is None:
        raise HTTPException(status_code=404, detail="AI triage assessment not found")
    return AiTriageAssessmentRead.model_validate(item)


@router.post(
    "/findings/sca/{finding_id}/ai-triage",
    response_model=AiTriageAssessmentRead,
    status_code=201,
)
def generate_sca_ai_triage(
    finding_id: UUID,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AiTriageAssessmentRead:
    """Genera una propuesta local de triaje sin modificar la decision humana."""
    try:
        item = AiTriageService(db, settings=settings).generate_sca(finding_id=finding_id)
    except AiFeatureDisabledError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AiTriageIdentityError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except OllamaError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return AiTriageAssessmentRead.model_validate(item)
