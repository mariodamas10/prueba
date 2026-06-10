from datetime import datetime
from uuid import UUID

from app.schemas.common import OrmModel


class VulnerabilityBundleBasic(OrmModel):
    id: UUID
    bundle_name: str
    bundle_version: str
    generated_at: datetime
    imported_at: datetime | None
    valid_until: datetime | None
    sha256: str
    signature_verified: bool
    status: str
    source_host_label: str


class AnalysisExecutionBase(OrmModel):
    id: UUID
    project_id: UUID
    vulnerability_bundle_id: UUID | None
    execution_type: str
    pipeline_id: str | None
    build_number: int | None
    branch: str | None
    commit_sha: str | None
    started_at: datetime
    finished_at: datetime | None
    status: str
    trigger_type: str | None
    notes: str | None


class ProjectExecutionRead(AnalysisExecutionBase):
    tool_runs_count: int
    artifacts_count: int


class ExecutionDetail(AnalysisExecutionBase):
    project_name: str
    vulnerability_bundle: VulnerabilityBundleBasic | None
    tool_runs_count: int
    artifacts_count: int


class ToolRunRead(OrmModel):
    id: UUID
    execution_id: UUID
    tool_name: str
    tool_version: str
    started_at: datetime
    finished_at: datetime | None
    exit_code: int | None
    status: str
    config_hash: str | None
    command_summary: str | None


class ArtifactRead(OrmModel):
    id: UUID
    tool_run_id: UUID
    tool_name: str
    artifact_type: str
    logical_name: str
    storage_uri: str
    sha256: str | None
    size_bytes: int | None
    retention_policy: str
    created_at: datetime


class DownloadableEvidenceRead(OrmModel):
    id: UUID
    label: str
    filename: str
    artifact_type: str
    tool_name: str
    size_bytes: int | None
    sha256: str | None
