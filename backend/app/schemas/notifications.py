from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.common import OrmModel


class SecurityNotificationRead(OrmModel):
    id: str
    kind: str
    severity: str
    project_id: UUID
    execution_id: UUID
    trigger_type: str | None
    title: str
    message: str
    counts: dict[str, int]
    cves: list[str]
    created_at: datetime
    route: str
    filters: dict[str, Any]


class NotificationEventRead(BaseModel):
    id: str
    source: str
    kind: str
    tone: str
    title: str
    message: str
    created_at: datetime
    project_id: UUID | None = None
    execution_id: UUID | None = None
    trigger_type: str | None = None
    severity: str | None = None
    route: str | None = None
    url: str | None = None
    counts: dict[str, int] = Field(default_factory=dict)
    cves: list[str] = Field(default_factory=list)
    payload: dict[str, Any] = Field(default_factory=dict)


class JenkinsCompletedEventCreate(BaseModel):
    job_key: str
    jenkins_job_name: str
    build_number: int | None = None
    build_url: str | None = None
    result: str
    project_id: UUID | None = None
    execution_id: UUID | None = None
    trigger_type: str | None = None
    duration_seconds: float | None = None
    message: str | None = None
