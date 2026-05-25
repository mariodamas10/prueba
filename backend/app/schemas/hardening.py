from uuid import UUID

from app.schemas.common import OrmModel


class HardeningResultRead(OrmModel):
    id: UUID
    tool_name: str
    binary_path: str
    arch: str
    nx: bool
    pie: bool
    relro: str
    canary: bool
    fortify_source: bool
    stripped: bool
    passed: bool


class HardeningControlSummary(OrmModel):
    passing: int
    total: int
    percent: int


class HardeningSummary(OrmModel):
    total_binaries: int
    passed: int
    failed: int
    score: int
    controls: dict[str, HardeningControlSummary]
    tools: list[str]
    architectures: list[str]
