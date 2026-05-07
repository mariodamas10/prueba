from datetime import datetime
from uuid import UUID

from app.schemas.common import OrmModel


class ProjectRead(OrmModel):
    id: UUID
    name: str
    repo_url: str | None
    language: str
    platform_type: str
    description: str | None
    created_at: datetime
    updated_at: datetime
