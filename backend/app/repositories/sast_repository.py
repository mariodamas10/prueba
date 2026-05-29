from uuid import UUID

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session, joinedload, selectinload
from sqlalchemy.sql import Select

from app.core.errors import EntityNotFoundError
from app.db.models import (
    FINDING_STATUSES,
    AnalysisExecution,
    FindingTriage,
    SastFinding,
    SastFindingLocation,
    ToolRun,
)
from app.repositories.finding_triage_repository import (
    FINDING_TYPE_SAST,
    FindingTriageRepository,
)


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
        execution = self.db.get(AnalysisExecution, execution_id)
        if execution is None:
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
            .options(
                joinedload(SastFinding.tool_run).joinedload(ToolRun.execution),
                selectinload(SastFinding.locations),
            )
            .where(SastFinding.id.in_(paged_ids))
        )
        findings_by_id = {
            finding.id: finding for finding in self.db.scalars(findings_statement).unique().all()
        }
        triage_by_fingerprint = FindingTriageRepository(self.db).get_by_fingerprints(
            project_id=execution.project_id,
            finding_type=FINDING_TYPE_SAST,
            fingerprints=[
                finding.fingerprint
                for finding in findings_by_id.values()
                if finding.fingerprint is not None
            ],
        )
        return [
            self._to_item(
                findings_by_id[finding_id],
                triage_by_fingerprint.get(findings_by_id[finding_id].fingerprint or ""),
            )
            for finding_id in paged_ids
        ], total

    def list_all_findings(self, execution_id: UUID) -> list[dict]:
        execution = self.db.get(AnalysisExecution, execution_id)
        if execution is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        finding_ids = list(self.db.scalars(self._build_id_statement(execution_id=execution_id)).all())
        if not finding_ids:
            return []

        findings_statement = (
            select(SastFinding)
            .options(
                joinedload(SastFinding.tool_run).joinedload(ToolRun.execution),
                selectinload(SastFinding.locations),
            )
            .where(SastFinding.id.in_(finding_ids))
        )
        findings_by_id = {
            finding.id: finding for finding in self.db.scalars(findings_statement).unique().all()
        }
        triage_by_fingerprint = FindingTriageRepository(self.db).get_by_fingerprints(
            project_id=execution.project_id,
            finding_type=FINDING_TYPE_SAST,
            fingerprints=[
                findings_by_id[finding_id].fingerprint
                for finding_id in finding_ids
                if findings_by_id[finding_id].fingerprint is not None
            ],
        )
        return [
            self._to_item(
                findings_by_id[finding_id],
                triage_by_fingerprint.get(findings_by_id[finding_id].fingerprint or ""),
            )
            for finding_id in finding_ids
        ]

    def update_triage(
        self,
        finding_id: UUID,
        status: str,
        comment: str | None = None,
        reviewed_by: str | None = None,
    ) -> dict:
        if status not in FINDING_STATUSES:
            raise ValueError(f"status must be one of {', '.join(FINDING_STATUSES)}")

        finding = self._get_finding_with_execution(finding_id)
        if finding.fingerprint is None:
            raise ValueError("finding has no fingerprint")

        project_id = finding.tool_run.execution.project_id
        triage = FindingTriageRepository(self.db).upsert(
            project_id=project_id,
            finding_type=FINDING_TYPE_SAST,
            fingerprint=finding.fingerprint,
            status=status,
            comment=comment,
            reviewed_by=reviewed_by,
        )
        self.db.commit()
        self.db.refresh(triage)
        return self._to_item(finding, triage)

    def finding_history(self, finding_id: UUID) -> list[dict]:
        finding = self._get_finding_with_execution(finding_id)
        if finding.fingerprint is None:
            return []

        project_id = finding.tool_run.execution.project_id
        triage = FindingTriageRepository(self.db).get_by_fingerprints(
            project_id=project_id,
            finding_type=FINDING_TYPE_SAST,
            fingerprints=[finding.fingerprint],
        ).get(finding.fingerprint)
        statement = (
            select(SastFinding)
            .join(ToolRun, ToolRun.id == SastFinding.tool_run_id)
            .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
            .options(
                joinedload(SastFinding.tool_run).joinedload(ToolRun.execution),
                selectinload(SastFinding.locations),
            )
            .where(
                AnalysisExecution.project_id == project_id,
                SastFinding.fingerprint == finding.fingerprint,
            )
            .order_by(AnalysisExecution.started_at.desc(), SastFinding.id.desc())
        )
        items = self.db.scalars(statement).unique().all()
        return [self._to_history_item(item, triage) for item in items]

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
        triage_status = func.coalesce(FindingTriage.status, SastFinding.status)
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
            filters.append(triage_status == status)

        if file_path:
            filters.append(SastFindingLocation.file_path.ilike(f"%{file_path}%"))
            grouped_findings = (
                select(
                    SastFinding.id.label("id"),
                    SastFinding.severity.label("severity"),
                    SastFinding.rule_id.label("rule_id"),
                )
                .join(ToolRun, ToolRun.id == SastFinding.tool_run_id)
                .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
                .outerjoin(
                    FindingTriage,
                    SastRepository._triage_join_condition(),
                )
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
                .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
                .outerjoin(
                    FindingTriage,
                    SastRepository._triage_join_condition(),
                )
                .where(*filters)
                .order_by(SastFinding.severity, SastFinding.rule_id, SastFinding.id)
            )
        return id_statement

    @staticmethod
    def _triage_join_condition():
        return and_(
            FindingTriage.project_id == AnalysisExecution.project_id,
            FindingTriage.finding_type == FINDING_TYPE_SAST,
            FindingTriage.fingerprint == SastFinding.fingerprint,
        )

    def _get_finding_with_execution(self, finding_id: UUID) -> SastFinding:
        statement = (
            select(SastFinding)
            .options(
                joinedload(SastFinding.tool_run).joinedload(ToolRun.execution),
                selectinload(SastFinding.locations),
            )
            .where(SastFinding.id == finding_id)
        )
        finding = self.db.scalars(statement).unique().one_or_none()
        if finding is None:
            raise EntityNotFoundError("sast_finding", str(finding_id))
        return finding

    @staticmethod
    def _to_item(finding: SastFinding, triage: FindingTriage | None = None) -> dict:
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
            "fingerprint": finding.fingerprint,
            "fingerprint_algorithm": finding.fingerprint_algorithm,
            "status": triage.status if triage else finding.status,
            "triage_comment": triage.comment if triage else None,
            "reviewed_by": triage.reviewed_by if triage else None,
            "reviewed_at": triage.reviewed_at if triage else None,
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
                    "snippet": location.snippet,
                    "snippet_start_line": location.snippet_start_line,
                    "snippet_end_line": location.snippet_end_line,
                }
                for location in finding.locations
            ],
        }

    @staticmethod
    def _to_history_item(finding: SastFinding, triage: FindingTriage | None = None) -> dict:
        execution = finding.tool_run.execution
        primary_location = finding.locations[0] if finding.locations else None
        return {
            "finding_id": finding.id,
            "execution_id": execution.id,
            "build_number": execution.build_number,
            "branch": execution.branch,
            "commit_sha": execution.commit_sha,
            "started_at": execution.started_at,
            "status": triage.status if triage else finding.status,
            "file_path": primary_location.file_path if primary_location else None,
            "start_line": primary_location.start_line if primary_location else None,
        }
