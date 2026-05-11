from datetime import timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AnalysisExecution, FindingTriage, SastFinding, ToolRun
from app.repositories.finding_triage_repository import DEFAULT_TRIAGE_STATUS, FINDING_TYPE_SAST


INACTIVE_SAST_TREND_STATUSES = {"false_positive", "fixed", "ignored"}


class ChartRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def sast_trend(self, execution: AnalysisExecution, days: int = 30) -> list[dict]:
        executions = self._trend_executions(execution, days)
        if not executions:
            return []

        execution_ids = [item.id for item in executions]
        findings_by_execution = self._sast_findings_by_execution(execution_ids)
        trend_fingerprints = {
            fingerprint
            for findings in findings_by_execution.values()
            for fingerprint, _severity in findings
            if fingerprint
        }
        triage_statuses = self._triage_statuses(execution.project_id, trend_fingerprints)
        previous_execution = self._previous_execution(executions[0])
        previous_fingerprints = (
            self._sast_fingerprints(previous_execution.id) if previous_execution else set()
        )

        points = []
        for trend_execution in executions:
            findings = findings_by_execution.get(trend_execution.id, [])
            current_fingerprints = {
                fingerprint for fingerprint, _severity in findings if fingerprint
            }
            active_findings = [
                (fingerprint, severity)
                for fingerprint, severity in findings
                if self._is_active_sast_trend_finding(fingerprint, triage_statuses)
            ]
            points.append(
                {
                    "date": trend_execution.started_at.date().isoformat(),
                    "execution_id": trend_execution.id,
                    "build_number": trend_execution.build_number,
                    "total": len(findings),
                    "active": len(active_findings),
                    "critical": sum(
                        1 for _fingerprint, severity in active_findings if severity == "critical"
                    ),
                    "high": sum(
                        1 for _fingerprint, severity in active_findings if severity == "high"
                    ),
                    "new": len(current_fingerprints - previous_fingerprints),
                    "fixed": len(previous_fingerprints - current_fingerprints),
                }
            )
            previous_fingerprints = current_fingerprints
        return points

    def _trend_executions(self, execution: AnalysisExecution, days: int) -> list[AnalysisExecution]:
        window_start = execution.started_at - timedelta(days=days)
        filters = [
            AnalysisExecution.project_id == execution.project_id,
            AnalysisExecution.started_at >= window_start,
            AnalysisExecution.started_at <= execution.started_at,
        ]
        if execution.branch:
            filters.append(AnalysisExecution.branch == execution.branch)
        statement = select(AnalysisExecution).where(*filters).order_by(
            AnalysisExecution.started_at,
            AnalysisExecution.id,
        )
        return list(self.db.scalars(statement).all())

    def _sast_findings_by_execution(
        self,
        execution_ids: list[UUID],
    ) -> dict[UUID, list[tuple[str | None, str]]]:
        findings_by_execution: dict[UUID, list[tuple[str | None, str]]] = {
            execution_id: [] for execution_id in execution_ids
        }
        if not execution_ids:
            return findings_by_execution

        statement = (
            select(ToolRun.execution_id, SastFinding.fingerprint, SastFinding.severity)
            .join(ToolRun, ToolRun.id == SastFinding.tool_run_id)
            .where(ToolRun.execution_id.in_(execution_ids))
        )
        for execution_id, fingerprint, severity in self.db.execute(statement).all():
            findings_by_execution.setdefault(execution_id, []).append((fingerprint, severity))
        return findings_by_execution

    def _triage_statuses(self, project_id: UUID, fingerprints: set[str]) -> dict[str, str]:
        if not fingerprints:
            return {}
        statement = select(FindingTriage.fingerprint, FindingTriage.status).where(
            FindingTriage.project_id == project_id,
            FindingTriage.finding_type == FINDING_TYPE_SAST,
            FindingTriage.fingerprint.in_(fingerprints),
        )
        return {fingerprint: status for fingerprint, status in self.db.execute(statement).all()}

    def _previous_execution(self, execution: AnalysisExecution) -> AnalysisExecution | None:
        filters = [
            AnalysisExecution.project_id == execution.project_id,
            AnalysisExecution.started_at < execution.started_at,
        ]
        if execution.branch:
            filters.append(AnalysisExecution.branch == execution.branch)
        statement = (
            select(AnalysisExecution)
            .where(*filters)
            .order_by(AnalysisExecution.started_at.desc())
            .limit(1)
        )
        return self.db.scalar(statement)

    def _sast_fingerprints(self, execution_id: UUID) -> set[str]:
        statement = (
            select(SastFinding.fingerprint)
            .join(ToolRun, ToolRun.id == SastFinding.tool_run_id)
            .where(
                ToolRun.execution_id == execution_id,
                SastFinding.fingerprint.is_not(None),
            )
        )
        return {fingerprint for fingerprint in self.db.scalars(statement).all() if fingerprint}

    @staticmethod
    def _is_active_sast_trend_finding(
        fingerprint: str | None,
        triage_statuses: dict[str, str],
    ) -> bool:
        if fingerprint is None:
            return True
        status = triage_statuses.get(fingerprint, DEFAULT_TRIAGE_STATUS)
        return status not in INACTIVE_SAST_TREND_STATUSES
