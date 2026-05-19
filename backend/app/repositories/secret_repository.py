from datetime import timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload
from sqlalchemy.sql import Select

from app.core.errors import EntityNotFoundError
from app.db.models import AnalysisExecution, SecretFinding, ToolRun


INACTIVE_SECRET_STATUSES = {"false_positive", "fixed", "ignored"}


class SecretRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_findings(
        self,
        execution_id: UUID,
        page: int,
        page_size: int,
        detector: str | None = None,
        rule_id: str | None = None,
        file_path: str | None = None,
        redaction_state: str | None = None,
        status: str | None = None,
    ) -> tuple[list[dict], int]:
        execution = self.db.get(AnalysisExecution, execution_id)
        if execution is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        id_statement = self._build_id_statement(
            execution_id=execution_id,
            detector=detector,
            rule_id=rule_id,
            file_path=file_path,
            redaction_state=redaction_state,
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
            select(SecretFinding)
            .options(joinedload(SecretFinding.tool_run))
            .where(SecretFinding.id.in_(paged_ids))
        )
        findings_by_id = {
            finding.id: finding for finding in self.db.scalars(findings_statement).unique().all()
        }
        return [self._to_item(findings_by_id[finding_id]) for finding_id in paged_ids], total

    def get_summary(self, execution_id: UUID) -> dict:
        execution = self.db.get(AnalysisExecution, execution_id)
        if execution is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        status_counts = self._counts_by(SecretFinding.status, execution_id)
        redaction_counts = self._counts_by(SecretFinding.redaction_state, execution_id)
        total = sum(status_counts.values())
        active = sum(
            count for status, count in status_counts.items() if status not in INACTIVE_SECRET_STATUSES
        )

        return {
            "totals": {
                "findings": total,
                "active": active,
                "pending_redaction": redaction_counts.get("pending", 0),
                "redacted": redaction_counts.get("redacted", 0),
            },
            "by_status": self._breakdown(status_counts),
            "by_redaction_state": self._breakdown(redaction_counts),
            "by_detector": self._breakdown(self._counts_by(SecretFinding.detector, execution_id), limit=10),
            "top_files": self.top_files(execution_id),
            "trend": self.trend(execution),
            "generated_at": execution.finished_at or execution.started_at,
        }

    def top_files(self, execution_id: UUID, limit: int = 8) -> list[dict]:
        statement = (
            select(SecretFinding.file_path, func.count(SecretFinding.id))
            .join(ToolRun, ToolRun.id == SecretFinding.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
            .group_by(SecretFinding.file_path)
            .order_by(func.count(SecretFinding.id).desc())
            .limit(limit)
        )
        return [
            {"label": self._compact_path(file_path, 2), "value": int(total), "sub": file_path}
            for file_path, total in self.db.execute(statement).all()
        ]

    def trend(self, execution: AnalysisExecution, days: int = 30) -> list[dict]:
        window_start = execution.started_at - timedelta(days=days)
        filters = [
            AnalysisExecution.project_id == execution.project_id,
            AnalysisExecution.started_at >= window_start,
            AnalysisExecution.started_at <= execution.started_at,
        ]
        if execution.branch:
            filters.append(AnalysisExecution.branch == execution.branch)

        executions = list(
            self.db.scalars(
                select(AnalysisExecution).where(*filters).order_by(
                    AnalysisExecution.started_at,
                    AnalysisExecution.id,
                )
            ).all()
        )
        if not executions:
            return []

        execution_ids = [item.id for item in executions]
        rows = self.db.execute(
            select(
                ToolRun.execution_id,
                SecretFinding.status,
                SecretFinding.redaction_state,
                func.count(SecretFinding.id),
            )
            .join(ToolRun, ToolRun.id == SecretFinding.tool_run_id)
            .where(ToolRun.execution_id.in_(execution_ids))
            .group_by(ToolRun.execution_id, SecretFinding.status, SecretFinding.redaction_state)
        ).all()

        counts: dict[UUID, dict[str, int]] = {
            execution_id: {
                "total": 0,
                "active": 0,
                "pending_redaction": 0,
                "redacted": 0,
            }
            for execution_id in execution_ids
        }
        for execution_id, status, redaction_state, total in rows:
            bucket = counts[execution_id]
            value = int(total)
            bucket["total"] += value
            if status not in INACTIVE_SECRET_STATUSES:
                bucket["active"] += value
            if redaction_state == "pending":
                bucket["pending_redaction"] += value
            if redaction_state == "redacted":
                bucket["redacted"] += value

        return [
            {
                "date": item.started_at.date().isoformat(),
                "execution_id": item.id,
                "build_number": item.build_number,
                **counts[item.id],
            }
            for item in executions
        ]

    @staticmethod
    def _build_id_statement(
        execution_id: UUID,
        detector: str | None = None,
        rule_id: str | None = None,
        file_path: str | None = None,
        redaction_state: str | None = None,
        status: str | None = None,
    ) -> Select:
        filters = [ToolRun.execution_id == execution_id]
        if detector:
            filters.append(SecretFinding.detector.ilike(f"%{detector}%"))
        if rule_id:
            filters.append(SecretFinding.rule_id.ilike(f"%{rule_id}%"))
        if file_path:
            filters.append(SecretFinding.file_path.ilike(f"%{file_path}%"))
        if redaction_state:
            filters.append(SecretFinding.redaction_state == redaction_state)
        if status:
            filters.append(SecretFinding.status == status)

        return (
            select(SecretFinding.id)
            .join(ToolRun, ToolRun.id == SecretFinding.tool_run_id)
            .where(*filters)
            .order_by(
                SecretFinding.redaction_state,
                SecretFinding.detector,
                SecretFinding.file_path,
                SecretFinding.id,
            )
        )

    def _counts_by(self, column, execution_id: UUID) -> dict[str, int]:
        statement = (
            select(column, func.count(SecretFinding.id))
            .join(ToolRun, ToolRun.id == SecretFinding.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
            .group_by(column)
        )
        return {str(label): int(total) for label, total in self.db.execute(statement).all()}

    @staticmethod
    def _breakdown(counts: dict[str, int], limit: int | None = None) -> list[dict]:
        items = [
            {"label": label, "value": value}
            for label, value in sorted(counts.items(), key=lambda item: item[1], reverse=True)
        ]
        return items[:limit] if limit is not None else items

    @staticmethod
    def _compact_path(path: str, max_segments: int) -> str:
        parts = [part for part in path.replace("\\", "/").split("/") if part]
        if len(parts) <= max_segments:
            return path
        return f".../{'/'.join(parts[-max_segments:])}"

    @staticmethod
    def _to_item(finding: SecretFinding) -> dict:
        return {
            "id": finding.id,
            "tool_name": finding.tool_run.tool_name,
            "detector": finding.detector,
            "rule_id": finding.rule_id,
            "description": finding.description,
            "file_path": finding.file_path,
            "start_line": finding.start_line,
            "end_line": finding.end_line,
            "redaction_state": finding.redaction_state,
            "status": finding.status,
        }
