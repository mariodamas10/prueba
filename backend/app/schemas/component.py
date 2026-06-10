from uuid import UUID

from pydantic import BaseModel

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


class ComponentInventorySummary(BaseModel):
    components: int
    direct_components: int
    transitive_components: int
    components_with_cve: int
    components_to_review: int
    coverage_percent: int
    source_counts: dict[str, int]


class ComponentVulnerability(BaseModel):
    id: UUID
    vulnerability_id: str
    source: str
    base_severity: str
    reported_severity: str
    cvss_score: float | None
    cwe_ids: str | None
    description: str | None
    data_source_url: str | None
    detection_phase: str
    fix_available: bool
    fix_versions: str | None
    status: str


class ComponentInventoryItem(BaseModel):
    component: ComponentRead
    cve_count: int
    max_severity: str | None
    fix_versions: list[str]
    detected_by: list[str]
    vulnerabilities: list[ComponentVulnerability]
