from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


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


class DeterministicIdentityEvaluationRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["exact", "compatible", "incompatible", "indeterminate"]
    observed_cpe: str | None
    scanner_candidate_cpes: list[str]
    matched_nvd_cpes: list[str]
    reason_codes: list[str]


class DeterministicVersionEvaluationRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["within_range", "outside_range", "exact", "indeterminate"]
    observed_version: str | None
    comparison_scheme: str
    matched_constraints: list[dict[str, Any]]
    reason_codes: list[str]


class DeterministicConfigurationEvaluationRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["satisfied", "not_satisfied", "indeterminate"]
    complete: bool
    evaluated_nodes: list[dict[str, Any]]
    unresolved_conditions: list[dict[str, Any]]
    reason_codes: list[str]


class DeterministicApplicabilityRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evaluation_status: Literal["applicable", "not_applicable", "indeterminate"]
    identity_evaluation: DeterministicIdentityEvaluationRead
    version_evaluation: DeterministicVersionEvaluationRead
    configuration_evaluation: DeterministicConfigurationEvaluationRead
    limitations: list[str]
    facts_for_model: list[str]


class AiTriageDataQualityRead(BaseModel):
    model_config = ConfigDict(extra="allow")

    component_identity_strength: str
    component_identity_independence: str
    cpe_compatibility: str
    nvd_retrieval_quality: str | None
    nvd_context_complete: bool
    scanner_context_truncated: bool
    circular_identity_evidence_risk: bool
    version_comparison_reliability: str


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
    deterministic_applicability: DeterministicApplicabilityRead
    data_quality: AiTriageDataQualityRead
    assessment: AiTriageContent
    total_duration_ms: int | None
    created_at: datetime

    @model_validator(mode="before")
    @classmethod
    def expose_verified_context(cls, value: Any) -> Any:
        if isinstance(value, dict):
            if "deterministic_applicability" in value and "data_quality" in value:
                return value
            context = value.get("context_snapshot")
            if not isinstance(context, dict):
                return value
            return {
                **value,
                "deterministic_applicability": context.get(
                    "deterministic_applicability"
                ),
                "data_quality": context.get("data_quality"),
            }

        context = getattr(value, "context_snapshot", None)
        if not isinstance(context, dict):
            return value
        return {
            "id": value.id,
            "model_name": value.model_name,
            "deterministic_applicability": context.get(
                "deterministic_applicability"
            ),
            "data_quality": context.get("data_quality"),
            "assessment": value.assessment,
            "total_duration_ms": value.total_duration_ms,
            "created_at": value.created_at,
        }
