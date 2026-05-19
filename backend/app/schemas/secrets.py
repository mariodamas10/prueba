from datetime import datetime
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
    redaction_state: str
    status: str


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
    pending_redaction: int
    redacted: int


class SecretSummaryTotals(OrmModel):
    findings: int
    active: int
    pending_redaction: int
    redacted: int


class SecretSummary(OrmModel):
    totals: SecretSummaryTotals
    by_status: list[SecretSummaryBreakdownItem]
    by_redaction_state: list[SecretSummaryBreakdownItem]
    by_detector: list[SecretSummaryBreakdownItem]
    top_files: list[SecretSummaryBreakdownItem]
    trend: list[SecretTrendPoint]
    generated_at: datetime | None = None
