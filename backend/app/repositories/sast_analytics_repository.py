import re
from datetime import timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import EntityNotFoundError
from app.db.models import (
    SEVERITY_LEVELS,
    AnalysisExecution,
    FindingTriage,
    SastFinding,
    SastFindingLocation,
    ToolRun,
)
from app.repositories.finding_metrics import build_finding_delta_metrics
from app.repositories.finding_triage_repository import DEFAULT_TRIAGE_STATUS, FINDING_TYPE_SAST


INACTIVE_SAST_TREND_STATUSES = {"false_positive", "fixed"}


class SastAnalyticsRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_summary(self, execution_id: UUID) -> dict:
        execution = self.db.get(AnalysisExecution, execution_id)
        if execution is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        by_severity = self.severity_counts(execution_id)
        current_fingerprints = self._sast_fingerprints(execution_id)
        reviewed, false_positive = self._current_triage_counts(execution, current_fingerprints)

        return {
            "totals": {
                "findings": self.count_findings(execution_id),
                "active": self._active_count(execution),
                "critical": by_severity.get("critical", 0),
                "high": by_severity.get("high", 0),
            },
            "by_severity": by_severity,
            "metrics": self._metrics(
                execution=execution,
                current_fingerprints=current_fingerprints,
                reviewed=reviewed,
                false_positive=false_positive,
            ),
            "top_cwes": self.top_cwes(execution_id),
            "top_files": self.top_files(execution_id),
            "trend": self.trend(execution),
        }

    def count_findings(self, execution_id: UUID) -> int:
        statement = (
            select(func.count(SastFinding.id))
            .join(ToolRun, ToolRun.id == SastFinding.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
        )
        return int(self.db.scalar(statement) or 0)

    def severity_counts(self, execution_id: UUID) -> dict[str, int]:
        statement = (
            select(SastFinding.severity, func.count())
            .join(ToolRun, ToolRun.id == SastFinding.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
            .group_by(SastFinding.severity)
        )
        counts = {severity: 0 for severity in SEVERITY_LEVELS}
        for severity, total in self.db.execute(statement).all():
            counts[str(severity)] = int(total)
        return counts

    def top_cwes(self, execution_id: UUID, limit: int = 6) -> list[dict]:
        statement = (
            select(SastFinding.cwe_ids)
            .join(ToolRun, ToolRun.id == SastFinding.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
        )
        counts: dict[str, int] = {}
        for cwe_ids in self.db.scalars(statement).all():
            for cwe in self._normalize_cwe_values(cwe_ids):
                counts[cwe] = counts.get(cwe, 0) + 1

        return [
            {"label": label, "value": value}
            for label, value in sorted(counts.items(), key=lambda item: item[1], reverse=True)[:limit]
        ]

    def top_files(self, execution_id: UUID, limit: int = 6) -> list[dict]:
        statement = (
            select(
                SastFindingLocation.file_path,
                func.count(func.distinct(SastFindingLocation.finding_id)),
            )
            .join(SastFinding, SastFinding.id == SastFindingLocation.finding_id)
            .join(ToolRun, ToolRun.id == SastFinding.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
            .group_by(SastFindingLocation.file_path)
            .order_by(func.count(func.distinct(SastFindingLocation.finding_id)).desc())
            .limit(limit)
        )
        return [
            {"label": self._compact_path(file_path, 2), "value": int(total), "sub": file_path}
            for file_path, total in self.db.execute(statement).all()
        ]

    def trend(self, execution: AnalysisExecution, days: int = 30) -> list[dict]:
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
        previous_execution = self._previous_execution(executions[0], execution_type="ci_pipeline")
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
                if self._is_active_trend_finding(fingerprint, triage_statuses)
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

    def _metrics(
        self,
        *,
        execution: AnalysisExecution,
        current_fingerprints: set[str],
        reviewed: int,
        false_positive: int,
    ) -> dict[str, int]:
        previous_execution = self._previous_execution(execution)
        previous = self._sast_fingerprints(previous_execution.id) if previous_execution else set()
        historical = self._historical_sast_fingerprints(execution)

        return build_finding_delta_metrics(
            current_fingerprints=current_fingerprints,
            previous_fingerprints=previous,
            historical_fingerprints=historical,
            reviewed=reviewed,
            false_positive=false_positive,
        )

    def _active_count(self, execution: AnalysisExecution) -> int:
        findings = self._sast_findings_by_execution([execution.id]).get(execution.id, [])
        fingerprints = {fingerprint for fingerprint, _severity in findings if fingerprint}
        triage_statuses = self._triage_statuses(execution.project_id, fingerprints)
        return sum(
            1
            for fingerprint, _severity in findings
            if self._is_active_trend_finding(fingerprint, triage_statuses)
        )

    def _trend_executions(self, execution: AnalysisExecution, days: int) -> list[AnalysisExecution]:
        window_start = execution.started_at - timedelta(days=days)
        filters = [
            AnalysisExecution.project_id == execution.project_id,
            AnalysisExecution.execution_type == "ci_pipeline",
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

    def _historical_sast_fingerprints(self, execution: AnalysisExecution) -> set[str]:
        statement = (
            select(SastFinding.fingerprint)
            .join(ToolRun, ToolRun.id == SastFinding.tool_run_id)
            .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
            .where(
                AnalysisExecution.project_id == execution.project_id,
                AnalysisExecution.started_at < execution.started_at,
                SastFinding.fingerprint.is_not(None),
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
            FindingTriage.finding_type == FINDING_TYPE_SAST,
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

    @staticmethod
    def _normalize_cwe_values(cwe_ids: str | None) -> list[str]:
        raw = (cwe_ids or "").strip()
        if not raw:
            return ["Sin CWE"]
        values = [value.replace("EXTERNAL/CWE/", "").strip() for value in re.split(r"[,;\s]+", raw)]
        normalized = [value for value in values if value]
        return normalized or ["Sin CWE"]

    @staticmethod
    def _compact_path(path: str, max_segments: int) -> str:
        parts = [part for part in path.replace("\\", "/").split("/") if part]
        if len(parts) <= max_segments:
            return path
        return f".../{'/'.join(parts[-max_segments:])}"

    @staticmethod
    def _is_active_trend_finding(
        fingerprint: str | None,
        triage_statuses: dict[str, str],
    ) -> bool:
        if fingerprint is None:
            return True
        status = triage_statuses.get(fingerprint, DEFAULT_TRIAGE_STATUS)
        return status not in INACTIVE_SAST_TREND_STATUSES
