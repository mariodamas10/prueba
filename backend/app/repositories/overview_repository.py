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
    ProductComponent,
    SastFinding,
    ScaFinding,
    SecretFinding,
    ToolRun,
)
from app.repositories.sast_analytics_repository import SastAnalyticsRepository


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
            "sast_by_severity": SastAnalyticsRepository(self.db).severity_counts(execution_id),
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
