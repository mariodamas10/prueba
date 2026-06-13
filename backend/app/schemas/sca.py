from uuid import UUID
from datetime import datetime
from typing import Any, Literal

from app.schemas.common import OrmModel
from app.schemas.component import ComponentBasic


class VulnerabilityRead(OrmModel):
    id: UUID
    vulnerability_id: str
    source: str
    base_severity: str
    cvss_score: float | None
    cvss_vector: str | None
    epss_score: float | None
    epss_percentile: float | None
    cwe_ids: str | None
    description: str | None
    data_source_url: str | None
    reference_urls: list[str] | dict | None
    risk_score: float | None


class ScaFindingRead(OrmModel):
    id: UUID
    tool_name: str
    component: ComponentBasic
    vulnerability: VulnerabilityRead
    source_evidence_id: UUID | None
    reported_severity: str
    detection_phase: str
    product_impact: bool
    match_type: str
    fix_available: bool
    fix_versions: str | None
    status: str
    triage_comment: str | None
    reviewed_by: str | None
    reviewed_at: datetime | None
    scanner_evidence: list[dict[str, Any]] | None
    fingerprint: str | None
    fingerprint_algorithm: str | None


class ScaFindingTriageUpdate(OrmModel):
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


class ScaFindingHistoryItem(OrmModel):
    finding_id: UUID
    execution_id: UUID
    execution_type: str
    build_number: int | None
    branch: str | None
    commit_sha: str | None
    started_at: datetime
    status: str
    component_name: str
    component_version: str | None
    vulnerability_id: str


class ScaSummaryTotals(OrmModel):
    findings: int
    active: int
    critical: int
    high: int


class ScaSummaryMetrics(OrmModel):
    new: int
    persistent: int
    fixed: int
    reopened: int
    reviewed: int
    false_positive: int


class ScaTrendPoint(OrmModel):
    date: str
    execution_id: UUID
    build_number: int | None
    total: int
    active: int
    critical: int
    high: int
    new: int
    fixed: int


class ScaSummary(OrmModel):
    totals: ScaSummaryTotals
    by_severity: dict[str, int]
    metrics: ScaSummaryMetrics
    trend: list[ScaTrendPoint]
