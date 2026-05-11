from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import EntityNotFoundError
from app.db.models import (
    SEVERITY_LEVELS,
    AnalysisExecution,
    Artifact,
    ComplianceFinding,
    FirmwareAnalysisResult,
    FuzzingCrash,
    FuzzingResult,
    HardeningResult,
    FindingTriage,
    ProductComponent,
    SastFinding,
    ScaFinding,
    SecretFinding,
    ToolRun,
)
from app.repositories.chart_repository import ChartRepository
from app.repositories.finding_triage_repository import DEFAULT_TRIAGE_STATUS, FINDING_TYPE_SAST


class OverviewRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_execution_summary(self, execution_id: UUID) -> dict:
        execution = self.db.get(AnalysisExecution, execution_id)
        if execution is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        totals = {
            "tool_runs": self._count_tool_runs(execution_id),
            "artifacts": self._count_joined(Artifact.id, Artifact, execution_id),
            "sast_findings": self._count_joined(SastFinding.id, SastFinding, execution_id),
            "sca_findings": self._count_joined(ScaFinding.id, ScaFinding, execution_id),
            "compliance_findings": self._count_joined(
                ComplianceFinding.id,
                ComplianceFinding,
                execution_id,
            ),
            "secret_findings": self._count_joined(SecretFinding.id, SecretFinding, execution_id),
            "components": self._count_components(execution_id),
            "vulnerabilities": self._count_distinct_vulnerabilities(execution_id),
            "fuzzing_results": self._count_joined(FuzzingResult.id, FuzzingResult, execution_id),
            "fuzzing_crashes": self._count_fuzzing_crashes(execution_id),
            "hardening_results": self._count_joined(HardeningResult.id, HardeningResult, execution_id),
            "firmware_results": self._count_joined(
                FirmwareAnalysisResult.id,
                FirmwareAnalysisResult,
                execution_id,
            ),
        }

        return {
            "execution": {
                "id": execution.id,
                "project_id": execution.project_id,
                "build_number": execution.build_number,
                "status": execution.status,
                "branch": execution.branch,
                "commit_sha": execution.commit_sha,
                "execution_type": execution.execution_type,
            },
            "totals": totals,
            "sast_by_severity": self._severity_counts(SastFinding.severity, SastFinding, execution_id),
            "sast_metrics": self._sast_metrics(execution),
            "sast_trend": ChartRepository(self.db).sast_trend(execution),
            "sca_by_severity": self._severity_counts(
                ScaFinding.reported_severity,
                ScaFinding,
                execution_id,
            ),
        }

    def _count_tool_runs(self, execution_id: UUID) -> int:
        statement = select(func.count(ToolRun.id)).where(ToolRun.execution_id == execution_id)
        return int(self.db.scalar(statement) or 0)

    def _count_components(self, execution_id: UUID) -> int:
        statement = select(func.count(ProductComponent.id)).where(
            ProductComponent.execution_id == execution_id
        )
        return int(self.db.scalar(statement) or 0)

    def _count_joined(self, column, model, execution_id: UUID) -> int:
        statement = (
            select(func.count(column))
            .select_from(model)
            .join(ToolRun, ToolRun.id == model.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
        )
        return int(self.db.scalar(statement) or 0)

    def _count_distinct_vulnerabilities(self, execution_id: UUID) -> int:
        statement = (
            select(func.count(func.distinct(ScaFinding.vulnerability_id)))
            .join(ToolRun, ToolRun.id == ScaFinding.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
        )
        return int(self.db.scalar(statement) or 0)

    def _count_fuzzing_crashes(self, execution_id: UUID) -> int:
        statement = (
            select(func.count(FuzzingCrash.id))
            .join(FuzzingResult, FuzzingResult.id == FuzzingCrash.fuzzing_result_id)
            .join(ToolRun, ToolRun.id == FuzzingResult.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
        )
        return int(self.db.scalar(statement) or 0)

    def _severity_counts(self, severity_column, model, execution_id: UUID) -> dict[str, int]:
        statement = (
            select(severity_column, func.count())
            .select_from(model)
            .join(ToolRun, ToolRun.id == model.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
            .group_by(severity_column)
        )
        counts = {severity: 0 for severity in SEVERITY_LEVELS}
        for severity, total in self.db.execute(statement).all():
            counts[str(severity)] = int(total)
        return counts

    def _sast_metrics(self, execution: AnalysisExecution) -> dict[str, int]:
        current = self._sast_fingerprints(execution.id)
        previous_execution = self._previous_execution(execution)
        previous = self._sast_fingerprints(previous_execution.id) if previous_execution else set()
        historical = self._historical_sast_fingerprints(execution)
        reviewed, false_positive = self._current_triage_counts(execution, current)

        return {
            "new": len(current - previous),
            "persistent": len(current & previous),
            "fixed": len(previous - current),
            "reopened": len((current - previous) & historical),
            "reviewed": reviewed,
            "false_positive": false_positive,
        }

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
