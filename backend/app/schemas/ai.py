from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AiMitigationContent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    problem_summary: str = Field(min_length=1, max_length=2000)
    security_impact: str = Field(min_length=1, max_length=2000)
    risk_status: Literal["confirmed", "conditional", "insufficient_context"]
    evidence: list[str] = Field(min_length=1, max_length=8)
    preconditions: list[str] = Field(min_length=1, max_length=8)
    mitigation_steps: list[str] = Field(min_length=1, max_length=8)
    functional_tradeoffs: list[str] = Field(min_length=1, max_length=8)
    secure_example: str | None = Field(default=None, max_length=6000)
    assumptions: list[str] = Field(default_factory=list, max_length=8)
    verification_steps: list[str] = Field(min_length=1, max_length=8)
    confidence: Literal["low", "medium", "high"]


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
