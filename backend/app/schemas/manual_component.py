from datetime import datetime
from typing import Literal
from uuid import UUID

from app.schemas.common import OrmModel


class ManualComponentBase(OrmModel):
    name: str
    version: str | None = None
    purl: str | None = None
    cpe: str | None = None
    component_role: Literal[
        "product_dependency",
        "optional_dependency",
        "dev_dependency",
        "transitive_dependency",
        "runtime_dependency",
        "build_tool",
        "sca_validation_fixture",
        "unknown",
    ] = "product_dependency"
    included_in_product_build: bool = True
    included_in_runtime_artifact: bool = True
    notes: str | None = None
    enabled: bool = True


class ManualComponentCreate(ManualComponentBase):
    created_by: str | None = None


class ManualComponentUpdate(OrmModel):
    name: str | None = None
    version: str | None = None
    purl: str | None = None
    cpe: str | None = None
    component_role: Literal[
        "product_dependency",
        "optional_dependency",
        "dev_dependency",
        "transitive_dependency",
        "runtime_dependency",
        "build_tool",
        "sca_validation_fixture",
        "unknown",
    ] | None = None
    included_in_product_build: bool | None = None
    included_in_runtime_artifact: bool | None = None
    notes: str | None = None
    enabled: bool | None = None


class ManualComponentRead(ManualComponentBase):
    id: UUID
    project_id: UUID
    created_by: str | None
    created_at: datetime
    updated_at: datetime


class ManualComponentExport(OrmModel):
    bomFormat: str
    specVersion: str
    version: int
    metadata: dict
    components: list[dict]


class ManualComponentOverlap(OrmModel):
    exists: bool
    match_type: str | None = None
    execution_id: UUID | None = None
    component_id: UUID | None = None
    name: str | None = None
    version: str | None = None
    purl: str | None = None
    cpe: str | None = None
