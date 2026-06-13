from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AiMitigationContent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    problem_summary: str = Field(min_length=1, max_length=2000)
    security_impact: str = Field(min_length=1, max_length=2000)
    risk_status: Literal["confirmed", "conditional", "insufficient_context"]
    mitigation_steps: list[str] = Field(min_length=1, max_length=8)
    functional_tradeoffs: list[str] = Field(default_factory=list, max_length=8)
    secure_example: str | None = Field(default=None, max_length=6000)
    assumptions: list[str] = Field(default_factory=list, max_length=8)
    verification_steps: list[str] = Field(min_length=1, max_length=8)
    confidence: Literal["low", "medium", "high"]


class AiTriageContent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    classification: Literal[
        "probable_true_positive",
        "probable_false_positive",
        "needs_review",
    ]
    confidence: Literal["low", "medium", "high"]
    summary: str = Field(min_length=1, max_length=2000)
    nvd_applicability: str = Field(min_length=1, max_length=2500)
    component_identity_assessment: str = Field(min_length=1, max_length=2000)
    product_presence_assessment: str = Field(min_length=1, max_length=2000)
    supporting_evidence: list[str] = Field(min_length=1, max_length=8)
    conflicting_evidence: list[str] = Field(default_factory=list, max_length=8)
    uncertainties: list[str] = Field(default_factory=list, max_length=8)
    analyst_checks: list[str] = Field(min_length=1, max_length=8)


class AiRecommendationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    finding_id: UUID
    location_id: UUID
    model_name: str
    commit_sha: str | None
    recommendation: AiMitigationContent
    total_duration_ms: int | None
    created_at: datetime


class AiTriageAssessmentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    model_name: str
    assessment: AiTriageContent
    total_duration_ms: int | None
    created_at: datetime
