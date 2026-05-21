from datetime import datetime
from typing import Literal
from uuid import UUID

from app.schemas.common import OrmModel


class SecretFindingRead(OrmModel):
    id: UUID
    tool_name: str
    detector: str
    rule_id: str
    description: str | None
    file_path: str
    start_line: int
    end_line: int | None
    fingerprint: str | None
    fingerprint_algorithm: str | None
    status: str
    triage_comment: str | None = None
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None


class SecretFindingTriageUpdate(OrmModel):
    status: Literal[
        "new",
        "unreviewed",
        "confirmed",
        "false_positive",
        "accepted_risk",
        "mitigated",
        "fixed",
    ]
    comment: str | None = None
    reviewed_by: str | None = None


class SecretFindingHistoryItem(OrmModel):
    finding_id: UUID
    execution_id: UUID
    build_number: int | None
    branch: str | None
    commit_sha: str | None
    started_at: datetime
    status: str
    file_path: str | None
    start_line: int | None
    detector: str
    rule_id: str


class SecretSummaryBreakdownItem(OrmModel):
    label: str
    value: int
    sub: str | None = None


class SecretTrendPoint(OrmModel):
    date: str
    execution_id: UUID
    build_number: int | None
    total: int
    active: int
    new: int
    fixed: int


class SecretSummaryTotals(OrmModel):
    findings: int
    active: int


class SecretSummaryMetrics(OrmModel):
    new: int
    persistent: int
    fixed: int
    reopened: int
    reviewed: int
    false_positive: int


class SecretSummary(OrmModel):
    totals: SecretSummaryTotals
    metrics: SecretSummaryMetrics
    by_status: list[SecretSummaryBreakdownItem]
    by_detector: list[SecretSummaryBreakdownItem]
    top_files: list[SecretSummaryBreakdownItem]
    trend: list[SecretTrendPoint]
    generated_at: datetime | None = None
