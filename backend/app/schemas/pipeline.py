from typing import Literal

from pydantic import BaseModel, Field


PipelineJobKey = Literal["general", "monitoring"]
PipelineParameterType = Literal["boolean", "string", "choice"]
PipelineParameterGroup = Literal["project", "tool", "compliance", "execution", "ingestion"]
PipelineRunState = Literal["queued", "running", "finished", "canceled", "unknown"]


class PipelineParameterOption(BaseModel):
    value: str
    label: str


class PipelineParameterRead(BaseModel):
    name: str
    label: str
    description: str
    type: PipelineParameterType
    group: PipelineParameterGroup
    default: bool | str
    options: list[PipelineParameterOption] = Field(default_factory=list)


class PipelineJobRead(BaseModel):
    key: PipelineJobKey
    label: str
    description: str
    jenkins_job_name: str | None
    configured: bool
    status_poll_interval_seconds: int
    parameters: list[PipelineParameterRead]


class PipelineJobsRead(BaseModel):
    jobs: list[PipelineJobRead]


class PipelineJobStatusRead(BaseModel):
    job_key: PipelineJobKey
    jenkins_job_name: str | None
    configured: bool
    state: PipelineRunState
    result: str | None
    build_number: int | None
    build_url: str | None
    duration_seconds: float | None
    message: str


class PipelineJobStatusesRead(BaseModel):
    jobs: list[PipelineJobStatusRead]


class PipelineRunCreate(BaseModel):
    job_key: PipelineJobKey
    parameters: dict[str, bool | str] = Field(default_factory=dict)


class PipelineRunQueued(BaseModel):
    job_key: PipelineJobKey
    jenkins_job_name: str
    queue_id: int | None
    queue_url: str | None
    status_code: int
    message: str


class PipelineRunStatusRead(BaseModel):
    state: PipelineRunState
    result: str | None
    build_number: int | None
    build_url: str | None
    duration_seconds: float | None
    queue_id: int | None
    queue_url: str | None
    message: str
