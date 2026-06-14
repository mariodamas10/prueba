from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


Verdict = Literal[
    "probable_true_positive",
    "probable_false_positive",
    "needs_review",
]
Confidence = Literal["low", "medium", "high"]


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
    facts: list[str]


class ScaAssessmentDataQualityRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    component_identity_strength: str
    component_identity_independence: str
    nvd_retrieval_quality: str | None
    nvd_context_complete: bool
    circular_identity_evidence_risk: bool
    version_comparison_reliability: str


class ScaProductPresenceRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    included_in_product_build: bool
    included_in_runtime_artifact: bool


class ScaDeterministicEvaluation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Verdict
    confidence: Confidence
    summary: str = Field(min_length=1, max_length=2000)
    applicability_summary: str = Field(min_length=1, max_length=2000)
    identity_summary: str = Field(min_length=1, max_length=2000)
    version_summary: str = Field(min_length=1, max_length=2000)
    configuration_summary: str = Field(min_length=1, max_length=2000)
    presence_summary: str = Field(min_length=1, max_length=2000)
    supporting_evidence: list[str] = Field(min_length=1, max_length=12)
    conflicting_evidence: list[str] = Field(default_factory=list, max_length=12)
    limitations: list[str] = Field(default_factory=list, max_length=16)
    analyst_checks: list[str] = Field(min_length=1, max_length=12)


class ScaDeterministicAssessmentRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    rule_version: str
    context_sha256: str
    vulnerability_bundle_id: UUID | None
    deterministic_applicability: DeterministicApplicabilityRead
    product_presence: ScaProductPresenceRead
    data_quality: ScaAssessmentDataQualityRead
    evaluation: ScaDeterministicEvaluation
    evaluated_at: datetime

    @model_validator(mode="before")
    @classmethod
    def expose_persisted_context(cls, value: Any) -> Any:
        if isinstance(value, dict):
            context = value.get("context_snapshot")
            if not isinstance(context, dict):
                return value
            return {
                "id": value.get("id"),
                "rule_version": value.get("rule_version"),
                "context_sha256": value.get("context_sha256"),
                "vulnerability_bundle_id": value.get("vulnerability_bundle_id"),
                "deterministic_applicability": context.get(
                    "deterministic_applicability"
                ),
                "product_presence": context.get("product_presence"),
                "data_quality": context.get("data_quality"),
                "evaluation": value.get("evaluation"),
                "evaluated_at": value.get("created_at"),
            }

        context = getattr(value, "context_snapshot", None)
        if not isinstance(context, dict):
            return value
        return {
            "id": value.id,
            "rule_version": value.rule_version,
            "context_sha256": value.context_sha256,
            "vulnerability_bundle_id": value.vulnerability_bundle_id,
            "deterministic_applicability": context.get(
                "deterministic_applicability"
            ),
            "product_presence": context.get("product_presence"),
            "data_quality": context.get("data_quality"),
            "evaluation": value.evaluation,
            "evaluated_at": value.created_at,
        }
