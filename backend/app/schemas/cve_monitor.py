from datetime import datetime
from uuid import UUID

from app.schemas.common import OrmModel, Page
from app.schemas.sca import ScaFindingRead


class CveMonitorExecutionRead(OrmModel):
    id: UUID
    execution_type: str
    build_number: int | None
    branch: str | None
    commit_sha: str | None
    started_at: datetime
    finished_at: datetime | None
    status: str
    trigger_type: str | None
    vulnerability_bundle_id: UUID | None


class CveMonitorSummary(OrmModel):
    total_findings: int
    new_findings: int
    affected_components: int
    max_severity: str | None
    pending_triage: int


class CveMonitorRead(OrmModel):
    monitor_execution: CveMonitorExecutionRead
    comparison_execution: CveMonitorExecutionRead | None
    summary: CveMonitorSummary
    findings: Page[ScaFindingRead]


class CveMonitorRunRead(OrmModel):
    execution: CveMonitorExecutionRead
    comparison_execution: CveMonitorExecutionRead | None
    summary: CveMonitorSummary
