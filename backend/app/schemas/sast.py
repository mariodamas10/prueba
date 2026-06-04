from datetime import datetime
from typing import Literal
from uuid import UUID

from app.schemas.common import OrmModel


class SastFindingLocationRead(OrmModel):
    id: UUID
    file_path: str
    start_line: int
    end_line: int | None
    start_column: int | None
    end_column: int | None
    function_name: str | None
    message: str | None


class SastSourceEvidenceRead(OrmModel):
    available: bool
    file_path: str
    start_line: int
    end_line: int | None
    content: str | None
    content_start_line: int | None
    content_end_line: int | None
    highlighted_line: int
    commit_sha: str | None
    reason: str | None


class SastFindingRead(OrmModel):
    id: UUID
    tool_name: str
    rule_id: str
    rule_name: str
    message: str
    severity: str
    security_severity: float | None
    precision: str | None
    category: str | None
    cwe_ids: str | None
    fingerprint: str | None
    fingerprint_algorithm: str | None
    status: str
    triage_comment: str | None
    reviewed_by: str | None
    reviewed_at: datetime | None
    locations: list[SastFindingLocationRead]


class SastFindingTriageUpdate(OrmModel):
    status: Literal[
        "new",
        "unreviewed",
        "confirmed",
        "false_positive",
        "accepted_risk",
        "fixed",
    ]
    comment: str | None = None
    reviewed_by: str | None = None


class SastFindingHistoryItem(OrmModel):
    finding_id: UUID
    execution_id: UUID
    build_number: int | None
    branch: str | None
    commit_sha: str | None
    started_at: datetime
    status: str
    file_path: str | None
    start_line: int | None


class SastSummaryTotals(OrmModel):
    findings: int
    active: int
    critical: int
    high: int


class SastSummaryMetrics(OrmModel):
    new: int
    persistent: int
    fixed: int
    reopened: int
    reviewed: int
    false_positive: int


class SastTrendPoint(OrmModel):
    date: str
    execution_id: UUID
    build_number: int | None
    total: int
    active: int
    critical: int
    high: int
    new: int
    fixed: int


class SastSummaryBreakdownItem(OrmModel):
    label: str
    value: int
    sub: str | None = None


class SastSummary(OrmModel):
    totals: SastSummaryTotals
    by_severity: dict[str, int]
    metrics: SastSummaryMetrics
    top_cwes: list[SastSummaryBreakdownItem]
    top_files: list[SastSummaryBreakdownItem]
    trend: list[SastTrendPoint]
