from uuid import UUID
from datetime import datetime
from typing import Literal

from app.schemas.common import OrmModel
from app.schemas.component import ComponentBasic


class VulnerabilityRead(OrmModel):
    id: UUID
    vulnerability_id: str
    source: str
    base_severity: str
    cvss_score: float | None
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
    evidence: str | None


class ScaFindingTriageUpdate(OrmModel):
    status: Literal[
        "new",
        "confirmed",
        "false_positive",
        "accepted_risk",
        "mitigated",
        "fixed",
        "ignored",
    ]
    comment: str | None = None
    reviewed_by: str | None = None
