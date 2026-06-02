from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.common import OrmModel


SecurityControlStatus = Literal["fulfilled", "partial", "not_fulfilled", "not_evaluated", "not_applicable"]
SecurityControlType = Literal["manual", "semiautomatic", "automatic"]


class SecurityControlCriterionRead(BaseModel):
    status: SecurityControlStatus
    label: str
    description: str


class SecurityControlEvaluationEvidenceRead(BaseModel):
    label: str
    value: str
    detail: str | None = None


class SecurityControlRead(BaseModel):
    id: str
    category_id: str
    category_title: str
    capability: str
    title: str
    control_type: SecurityControlType
    control_type_label: str
    evidence: str
    criteria: list[SecurityControlCriterionRead]
    frameworks: list[str]
    framework_labels: list[str] = Field(default_factory=list)
    weight: int
    weight_key: str
    weight_label: str
    status: SecurityControlStatus
    status_label: str
    status_source: str
    score_points: float
    max_score_points: float
    rationale: str | None = None
    evaluation_evidence: list[SecurityControlEvaluationEvidenceRead] = Field(default_factory=list)
    reviewer_comment: str | None = None
    reviewer: str | None = None
    updated_at: datetime | None = None


class SecurityControlSummaryRead(BaseModel):
    total_controls: int
    assessed_controls: int
    fulfilled: int
    partial: int
    not_fulfilled: int
    not_evaluated: int
    not_applicable: int
    manual_controls: int
    semiautomatic_controls: int
    automatic_controls: int
    score: int
    score_points: float
    max_score_points: float


class SecurityControlCategoryRead(BaseModel):
    id: str
    title: str
    capability: str
    description: str
    summary: SecurityControlSummaryRead
    controls: list[SecurityControlRead]


class SecurityControlFrameworkSummaryRead(BaseModel):
    key: str
    label: str
    total_controls: int
    score: int
    score_points: float
    max_score_points: float


class SecurityControlAttentionPointRead(BaseModel):
    id: str
    title: str
    category_title: str
    status: SecurityControlStatus
    status_label: str
    weight_label: str
    status_source: str


class SecurityControlAuditRead(BaseModel):
    execution_id: UUID
    project_name: str | None = None
    build_number: int | None = None
    generated_at: datetime
    catalog_version: str
    scoring_model: str
    summary: SecurityControlSummaryRead
    categories: list[SecurityControlCategoryRead]
    framework_summary: list[SecurityControlFrameworkSummaryRead]
    executive_summary: str
    attention_points: list[SecurityControlAttentionPointRead]


class SecurityControlAssessmentInput(BaseModel):
    control_id: str
    status: SecurityControlStatus
    reviewer_comment: str | None = Field(default=None, max_length=4000)
    reviewer: str | None = Field(default=None, max_length=160)


class SecurityControlManualAssessmentUpsert(BaseModel):
    control_id: str
    status: SecurityControlStatus
    reviewer_comment: str | None = Field(default=None, max_length=4000)
    reviewed_by: str | None = Field(default=None, max_length=160)


class SecurityControlManualAssessmentBulkUpsert(BaseModel):
    assessments: list[SecurityControlManualAssessmentUpsert] = Field(default_factory=list)


class SecurityControlManualAssessmentRead(OrmModel):
    id: UUID
    project_id: UUID
    catalog_version: str
    control_id: str
    status: SecurityControlStatus
    reviewer_comment: str | None = None
    reviewed_by: str | None = None
    reviewed_at: datetime
    created_at: datetime
    updated_at: datetime


class SecurityControlAuditExportRequest(BaseModel):
    assessments: list[SecurityControlAssessmentInput] = Field(default_factory=list)
    generated_by: str | None = Field(default=None, max_length=160)
