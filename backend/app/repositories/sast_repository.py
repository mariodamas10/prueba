from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload, selectinload
from sqlalchemy.sql import Select

from app.core.errors import EntityNotFoundError
from app.db.models import AnalysisExecution, SastFinding, SastFindingLocation, ToolRun


class SastRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_findings(
        self,
        execution_id: UUID,
        page: int,
        page_size: int,
        severity: str | None = None,
        tool_name: str | None = None,
        rule_id: str | None = None,
        cwe: str | None = None,
        file_path: str | None = None,
        status: str | None = None,
    ) -> tuple[list[dict], int]:
        if self.db.get(AnalysisExecution, execution_id) is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        id_statement = self._build_id_statement(
            execution_id=execution_id,
            severity=severity,
            tool_name=tool_name,
            rule_id=rule_id,
            cwe=cwe,
            file_path=file_path,
            status=status,
        )
        total = int(
            self.db.scalar(select(func.count()).select_from(id_statement.order_by(None).subquery())) or 0
        )
        paged_ids = list(
            self.db.scalars(id_statement.offset((page - 1) * page_size).limit(page_size)).all()
        )
        if not paged_ids:
            return [], total

        findings_statement = (
            select(SastFinding)
            .options(joinedload(SastFinding.tool_run), selectinload(SastFinding.locations))
            .where(SastFinding.id.in_(paged_ids))
        )
        findings_by_id = {
            finding.id: finding for finding in self.db.scalars(findings_statement).unique().all()
        }
        return [self._to_item(findings_by_id[finding_id]) for finding_id in paged_ids], total

    @staticmethod
    def _build_id_statement(
        execution_id: UUID,
        severity: str | None = None,
        tool_name: str | None = None,
        rule_id: str | None = None,
        cwe: str | None = None,
        file_path: str | None = None,
        status: str | None = None,
    ) -> Select:
        filters = [ToolRun.execution_id == execution_id]
        if severity:
            filters.append(SastFinding.severity == severity)
        if tool_name:
            filters.append(ToolRun.tool_name == tool_name)
        if rule_id:
            filters.append(SastFinding.rule_id == rule_id)
        if cwe:
            filters.append(SastFinding.cwe_ids.ilike(f"%{cwe}%"))
        if status:
            filters.append(SastFinding.status == status)

        if file_path:
            filters.append(SastFindingLocation.file_path.ilike(f"%{file_path}%"))
            grouped_findings = (
                select(
                    SastFinding.id.label("id"),
                    SastFinding.severity.label("severity"),
                    SastFinding.rule_id.label("rule_id"),
                )
                .join(ToolRun, ToolRun.id == SastFinding.tool_run_id)
                .join(SastFindingLocation, SastFindingLocation.finding_id == SastFinding.id)
                .where(*filters)
                .group_by(SastFinding.id, SastFinding.severity, SastFinding.rule_id)
                .subquery()
            )
            id_statement = select(grouped_findings.c.id).order_by(
                grouped_findings.c.severity,
                grouped_findings.c.rule_id,
                grouped_findings.c.id,
            )
        else:
            id_statement = (
                select(SastFinding.id)
                .join(ToolRun, ToolRun.id == SastFinding.tool_run_id)
                .where(*filters)
                .order_by(SastFinding.severity, SastFinding.rule_id, SastFinding.id)
            )
        return id_statement

    @staticmethod
    def _to_item(finding: SastFinding) -> dict:
        return {
            "id": finding.id,
            "tool_name": finding.tool_run.tool_name,
            "rule_id": finding.rule_id,
            "rule_name": finding.rule_name,
            "message": finding.message,
            "severity": finding.severity,
            "security_severity": finding.security_severity,
            "precision": finding.precision,
            "category": finding.category,
            "cwe_ids": finding.cwe_ids,
            "status": finding.status,
            "locations": [
                {
                    "id": location.id,
                    "file_path": location.file_path,
                    "start_line": location.start_line,
                    "end_line": location.end_line,
                    "start_column": location.start_column,
                    "end_column": location.end_column,
                    "function_name": location.function_name,
                    "message": location.message,
                }
                for location in finding.locations
            ],
        }
