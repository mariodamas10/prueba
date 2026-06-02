from datetime import datetime
from typing import Any
from uuid import UUID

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
