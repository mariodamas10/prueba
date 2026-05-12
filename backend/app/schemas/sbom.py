from uuid import UUID

from pydantic import BaseModel

from app.schemas.component import ComponentRead


class SbomSummary(BaseModel):
    components: int
    direct_components: int
    transitive_components: int
    components_with_cve: int
    components_to_review: int
    coverage_percent: int
    source_counts: dict[str, int]


class SbomComponentVulnerability(BaseModel):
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


class SbomComponentRead(BaseModel):
    component: ComponentRead
    cve_count: int
    max_severity: str | None
    fix_versions: list[str]
    vulnerabilities: list[SbomComponentVulnerability]
