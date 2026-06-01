from datetime import timedelta
from uuid import UUID

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session, joinedload
from sqlalchemy.sql import Select

from app.core.errors import EntityNotFoundError
from app.db.models import FINDING_STATUSES, AnalysisExecution, FindingTriage, SecretFinding, ToolRun
from app.repositories.finding_metrics import build_finding_delta_metrics
from app.repositories.finding_triage_repository import (
    DEFAULT_TRIAGE_STATUS,
    FINDING_TYPE_SECRET,
    FindingTriageRepository,
)


INACTIVE_SECRET_STATUSES = {"false_positive", "fixed"}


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
            .options(joinedload(SecretFinding.tool_run).joinedload(ToolRun.execution))
            .where(SecretFinding.id.in_(paged_ids))
        )
        findings_by_id = {
            finding.id: finding for finding in self.db.scalars(findings_statement).unique().all()
        }
        triage_by_fingerprint = FindingTriageRepository(self.db).get_by_fingerprints(
            project_id=execution.project_id,
            finding_type=FINDING_TYPE_SECRET,
            fingerprints=[
                findings_by_id[finding_id].fingerprint
                for finding_id in paged_ids
                if findings_by_id[finding_id].fingerprint is not None
            ],
        )
        return [
            self._to_item(
                findings_by_id[finding_id],
                triage_by_fingerprint.get(findings_by_id[finding_id].fingerprint or ""),
            )
            for finding_id in paged_ids
        ], total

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

        triage = FindingTriageRepository(self.db).upsert(
            project_id=finding.tool_run.execution.project_id,
            finding_type=FINDING_TYPE_SECRET,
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
            finding_type=FINDING_TYPE_SECRET,
            fingerprints=[finding.fingerprint],
        ).get(finding.fingerprint)
        statement = (
            select(SecretFinding)
            .join(ToolRun, ToolRun.id == SecretFinding.tool_run_id)
            .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
            .options(joinedload(SecretFinding.tool_run).joinedload(ToolRun.execution))
            .where(
                AnalysisExecution.project_id == project_id,
                SecretFinding.fingerprint == finding.fingerprint,
            )
            .order_by(AnalysisExecution.started_at.desc(), SecretFinding.id.desc())
        )
        items = self.db.scalars(statement).unique().all()
        return [self._to_history_item(item, triage) for item in items]

    def get_summary(self, execution_id: UUID) -> dict:
        execution = self.db.get(AnalysisExecution, execution_id)
        if execution is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        status_counts = self._status_counts(execution)
        total = sum(status_counts.values())
        active = sum(
            count for status, count in status_counts.items() if status not in INACTIVE_SECRET_STATUSES
        )
        current_fingerprints = self._secret_fingerprints(execution_id)
        reviewed, false_positive = self._current_triage_counts(execution, current_fingerprints)

        return {
            "totals": {
                "findings": total,
                "active": active,
            },
            "metrics": self._metrics(
                execution=execution,
                current_fingerprints=current_fingerprints,
                reviewed=reviewed,
                false_positive=false_positive,
            ),
            "by_status": self._breakdown(status_counts),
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
            AnalysisExecution.execution_type == "ci_pipeline",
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
        fingerprints_by_execution = self._secret_fingerprints_by_execution(execution_ids)
        previous_execution = self._previous_execution(executions[0], execution_type="ci_pipeline")
        previous_fingerprints = (
            self._secret_fingerprints(previous_execution.id) if previous_execution else set()
        )
        rows = self.db.execute(
            select(
                ToolRun.execution_id,
                func.coalesce(FindingTriage.status, SecretFinding.status),
                func.count(SecretFinding.id),
            )
            .join(ToolRun, ToolRun.id == SecretFinding.tool_run_id)
            .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
            .outerjoin(FindingTriage, SecretRepository._triage_join_condition())
            .where(ToolRun.execution_id.in_(execution_ids))
            .group_by(ToolRun.execution_id, func.coalesce(FindingTriage.status, SecretFinding.status))
        ).all()

        counts: dict[UUID, dict[str, int]] = {
            execution_id: {"total": 0, "active": 0}
            for execution_id in execution_ids
        }
        for execution_id, status, total in rows:
            bucket = counts[execution_id]
            value = int(total)
            bucket["total"] += value
            if status not in INACTIVE_SECRET_STATUSES:
                bucket["active"] += value

        points = []
        for item in executions:
            current_fingerprints = fingerprints_by_execution[item.id]
            points.append(
                {
                    "date": item.started_at.date().isoformat(),
                    "execution_id": item.id,
                    "build_number": item.build_number,
                    **counts[item.id],
                    "new": len(current_fingerprints - previous_fingerprints),
                    "fixed": len(previous_fingerprints - current_fingerprints),
                }
            )
            previous_fingerprints = current_fingerprints
        return points

    def _metrics(
        self,
        *,
        execution: AnalysisExecution,
        current_fingerprints: set[str],
        reviewed: int,
        false_positive: int,
    ) -> dict[str, int]:
        previous_execution = self._previous_execution(execution)
        previous = self._secret_fingerprints(previous_execution.id) if previous_execution else set()
        historical = self._historical_secret_fingerprints(execution)

        return build_finding_delta_metrics(
            current_fingerprints=current_fingerprints,
            previous_fingerprints=previous,
            historical_fingerprints=historical,
            reviewed=reviewed,
            false_positive=false_positive,
        )

    @staticmethod
    def _build_id_statement(
        execution_id: UUID,
        detector: str | None = None,
        rule_id: str | None = None,
        file_path: str | None = None,
        status: str | None = None,
    ) -> Select:
        triage_status = func.coalesce(FindingTriage.status, SecretFinding.status)
        filters = [ToolRun.execution_id == execution_id]
        if detector:
            filters.append(SecretFinding.detector.ilike(f"%{detector}%"))
        if rule_id:
            filters.append(SecretFinding.rule_id.ilike(f"%{rule_id}%"))
        if file_path:
            filters.append(SecretFinding.file_path.ilike(f"%{file_path}%"))
        if status:
            filters.append(triage_status == status)

        return (
            select(SecretFinding.id)
            .join(ToolRun, ToolRun.id == SecretFinding.tool_run_id)
            .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
            .outerjoin(FindingTriage, SecretRepository._triage_join_condition())
            .where(*filters)
            .order_by(
                SecretFinding.detector,
                SecretFinding.file_path,
                SecretFinding.start_line,
                SecretFinding.id,
            )
        )

    @staticmethod
    def _triage_join_condition():
        return and_(
            FindingTriage.project_id == AnalysisExecution.project_id,
            FindingTriage.finding_type == FINDING_TYPE_SECRET,
            FindingTriage.fingerprint == SecretFinding.fingerprint,
        )

    def _get_finding_with_execution(self, finding_id: UUID) -> SecretFinding:
        statement = (
            select(SecretFinding)
            .options(joinedload(SecretFinding.tool_run).joinedload(ToolRun.execution))
            .where(SecretFinding.id == finding_id)
        )
        finding = self.db.scalars(statement).unique().one_or_none()
        if finding is None:
            raise EntityNotFoundError("secret_finding", str(finding_id))
        return finding

    def _counts_by(self, column, execution_id: UUID) -> dict[str, int]:
        statement = (
            select(column, func.count(SecretFinding.id))
            .join(ToolRun, ToolRun.id == SecretFinding.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
            .group_by(column)
        )
        return {str(label): int(total) for label, total in self.db.execute(statement).all()}

    def _previous_execution(
        self,
        execution: AnalysisExecution,
        execution_type: str | None = None,
    ) -> AnalysisExecution | None:
        filters = [
            AnalysisExecution.project_id == execution.project_id,
            AnalysisExecution.started_at < execution.started_at,
        ]
        if execution_type:
            filters.append(AnalysisExecution.execution_type == execution_type)
        if execution.branch:
            filters.append(AnalysisExecution.branch == execution.branch)
        statement = (
            select(AnalysisExecution)
            .where(*filters)
            .order_by(AnalysisExecution.started_at.desc())
            .limit(1)
        )
        return self.db.scalar(statement)

    def _secret_fingerprints(self, execution_id: UUID) -> set[str]:
        statement = (
            select(SecretFinding.fingerprint)
            .join(ToolRun, ToolRun.id == SecretFinding.tool_run_id)
            .where(
                ToolRun.execution_id == execution_id,
                SecretFinding.fingerprint.is_not(None),
            )
        )
        return {fingerprint for fingerprint in self.db.scalars(statement).all() if fingerprint}

    def _secret_fingerprints_by_execution(self, execution_ids: list[UUID]) -> dict[UUID, set[str]]:
        fingerprints_by_execution: dict[UUID, set[str]] = {
            execution_id: set() for execution_id in execution_ids
        }
        if not execution_ids:
            return fingerprints_by_execution

        statement = (
            select(ToolRun.execution_id, SecretFinding.fingerprint)
            .join(ToolRun, ToolRun.id == SecretFinding.tool_run_id)
            .where(
                ToolRun.execution_id.in_(execution_ids),
                SecretFinding.fingerprint.is_not(None),
            )
        )
        for execution_id, fingerprint in self.db.execute(statement).all():
            if fingerprint:
                fingerprints_by_execution.setdefault(execution_id, set()).add(fingerprint)
        return fingerprints_by_execution

    def _historical_secret_fingerprints(self, execution: AnalysisExecution) -> set[str]:
        statement = (
            select(SecretFinding.fingerprint)
            .join(ToolRun, ToolRun.id == SecretFinding.tool_run_id)
            .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
            .where(
                AnalysisExecution.project_id == execution.project_id,
                AnalysisExecution.started_at < execution.started_at,
                SecretFinding.fingerprint.is_not(None),
            )
        )
        if execution.branch:
            statement = statement.where(AnalysisExecution.branch == execution.branch)
        return {fingerprint for fingerprint in self.db.scalars(statement).all() if fingerprint}

    def _current_triage_counts(
        self,
        execution: AnalysisExecution,
        current_fingerprints: set[str],
    ) -> tuple[int, int]:
        if not current_fingerprints:
            return 0, 0
        statement = select(FindingTriage.status, func.count()).where(
            FindingTriage.project_id == execution.project_id,
            FindingTriage.finding_type == FINDING_TYPE_SECRET,
            FindingTriage.fingerprint.in_(current_fingerprints),
            FindingTriage.status != DEFAULT_TRIAGE_STATUS,
        ).group_by(FindingTriage.status)
        reviewed = 0
        false_positive = 0
        for status, total in self.db.execute(statement).all():
            count = int(total)
            reviewed += count
            if status == "false_positive":
                false_positive = count
        return reviewed, false_positive

    def _status_counts(self, execution: AnalysisExecution) -> dict[str, int]:
        status_expr = func.coalesce(FindingTriage.status, SecretFinding.status)
        statement = (
            select(status_expr, func.count(SecretFinding.id))
            .join(ToolRun, ToolRun.id == SecretFinding.tool_run_id)
            .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
            .outerjoin(FindingTriage, SecretRepository._triage_join_condition())
            .where(ToolRun.execution_id == execution.id)
            .group_by(status_expr)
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
    def _to_item(finding: SecretFinding, triage: FindingTriage | None = None) -> dict:
        return {
            "id": finding.id,
            "tool_name": finding.tool_run.tool_name,
            "detector": finding.detector,
            "rule_id": finding.rule_id,
            "description": finding.description,
            "file_path": finding.file_path,
            "start_line": finding.start_line,
            "end_line": finding.end_line,
            "fingerprint": finding.fingerprint,
            "fingerprint_algorithm": finding.fingerprint_algorithm,
            "status": triage.status if triage else finding.status,
            "triage_comment": triage.comment if triage else None,
            "reviewed_by": triage.reviewed_by if triage else None,
            "reviewed_at": triage.reviewed_at if triage else None,
        }

    @staticmethod
    def _to_history_item(finding: SecretFinding, triage: FindingTriage | None = None) -> dict:
        execution = finding.tool_run.execution
        return {
            "finding_id": finding.id,
            "execution_id": execution.id,
            "build_number": execution.build_number,
            "branch": execution.branch,
            "commit_sha": execution.commit_sha,
            "started_at": execution.started_at,
            "status": triage.status if triage else finding.status,
            "file_path": finding.file_path,
            "start_line": finding.start_line,
            "detector": finding.detector,
            "rule_id": finding.rule_id,
        }
