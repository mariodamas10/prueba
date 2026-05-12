from uuid import UUID

from app.schemas.common import OrmModel


class ComponentRead(OrmModel):
    id: UUID
    execution_id: UUID
    name: str
    version: str | None
    purl: str | None
    cpe: str | None
    component_role: str
    included_in_product_build: bool
    included_in_runtime_artifact: bool
    confidence: float
    manually_reviewed: bool
    review_status: str
    notes: str | None


class ComponentBasic(OrmModel):
    id: UUID
    name: str
    version: str | None
    purl: str | None
    cpe: str | None
    component_role: str
    included_in_product_build: bool
    included_in_runtime_artifact: bool
    confidence: float
    review_status: str
