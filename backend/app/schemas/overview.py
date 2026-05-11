from uuid import UUID

from pydantic import BaseModel


class ExecutionSummaryIdentity(BaseModel):
    id: UUID
    project_id: UUID
    build_number: int | None
    status: str
    branch: str | None
    commit_sha: str | None
    execution_type: str


class ExecutionTotals(BaseModel):
    tool_runs: int
    artifacts: int
    sast_findings: int
    sca_findings: int
    compliance_findings: int
    secret_findings: int
    components: int
    vulnerabilities: int
    fuzzing_results: int
    fuzzing_crashes: int
    hardening_results: int
    firmware_results: int


class SastMetrics(BaseModel):
    new: int
    persistent: int
    fixed: int
    reopened: int
    reviewed: int
    false_positive: int


class SastTrendPoint(BaseModel):
    date: str
    execution_id: UUID
    build_number: int | None
    total: int
    active: int
    critical: int
    high: int
    new: int
    fixed: int


class ExecutionOverview(BaseModel):
    execution: ExecutionSummaryIdentity
    totals: ExecutionTotals
    sast_by_severity: dict[str, int]
    sast_metrics: SastMetrics
    sast_trend: list[SastTrendPoint]
    sca_by_severity: dict[str, int]
