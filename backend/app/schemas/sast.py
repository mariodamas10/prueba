from uuid import UUID

from app.schemas.common import OrmModel


class SastFindingLocationRead(OrmModel):
    id: UUID
    file_path: str
    start_line: int
    end_line: int | None
    start_column: int | None
    end_column: int | None
    function_name: str | None
    message: str | None


class SastFindingRead(OrmModel):
    id: UUID
    tool_name: str
    rule_id: str
    rule_name: str
    message: str
    severity: str
    security_severity: float | None
    precision: str | None
    category: str | None
    cwe_ids: str | None
    status: str
    locations: list[SastFindingLocationRead]
