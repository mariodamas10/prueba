from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload, undefer

from app.core.errors import EntityNotFoundError
from app.db.models import AnalysisExecution, Artifact, Project, ToolRun, VulnerabilityBundle


def _execution_counts() -> tuple:
    tool_runs_count = (
        select(func.count(ToolRun.id))
        .where(ToolRun.execution_id == AnalysisExecution.id)
        .correlate(AnalysisExecution)
        .scalar_subquery()
    )
    artifacts_count = (
        select(func.count(Artifact.id))
        .join(ToolRun, ToolRun.id == Artifact.tool_run_id)
        .where(ToolRun.execution_id == AnalysisExecution.id)
        .correlate(AnalysisExecution)
        .scalar_subquery()
    )
    return tool_runs_count, artifacts_count


class ExecutionRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_project_executions(self, project_id: UUID) -> list[dict]:
        if self.db.get(Project, project_id) is None:
            raise EntityNotFoundError("project", str(project_id))

        tool_runs_count, artifacts_count = _execution_counts()
        statement = (
            select(AnalysisExecution, tool_runs_count, artifacts_count)
            .where(AnalysisExecution.project_id == project_id)
            .order_by(AnalysisExecution.started_at.desc(), AnalysisExecution.id)
        )
        return [
            self._with_counts(execution, tool_count, artifact_count)
            for execution, tool_count, artifact_count in self.db.execute(statement).all()
        ]

    def get_execution_detail(self, execution_id: UUID) -> dict:
        tool_runs_count, artifacts_count = _execution_counts()
        statement = (
            select(AnalysisExecution, Project.name, VulnerabilityBundle, tool_runs_count, artifacts_count)
            .join(Project, Project.id == AnalysisExecution.project_id)
            .outerjoin(
                VulnerabilityBundle,
                VulnerabilityBundle.id == AnalysisExecution.vulnerability_bundle_id,
            )
            .where(AnalysisExecution.id == execution_id)
        )
        row = self.db.execute(statement).one_or_none()
        if row is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        execution, project_name, bundle, tool_count, artifact_count = row
        data = self._with_counts(execution, tool_count, artifact_count)
        data["project_name"] = project_name
        data["vulnerability_bundle"] = bundle
        return data

    def get_execution(self, execution_id: UUID) -> AnalysisExecution:
        statement = (
            select(AnalysisExecution)
            .options(selectinload(AnalysisExecution.vulnerability_bundle))
            .where(AnalysisExecution.id == execution_id)
        )
        execution = self.db.scalars(statement).one_or_none()
        if execution is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))
        return execution

    def get_latest_vulnerability_bundle(self, project_id: UUID) -> VulnerabilityBundle | None:
        if self.db.get(Project, project_id) is None:
            raise EntityNotFoundError("project", str(project_id))

        statement = (
            select(VulnerabilityBundle)
            .where(VulnerabilityBundle.status.notin_(("rejected", "archived")))
            .order_by(
                VulnerabilityBundle.generated_at.desc(),
                VulnerabilityBundle.imported_at.desc().nulls_last(),
                VulnerabilityBundle.id.desc(),
            )
            .limit(1)
        )
        return self.db.scalar(statement)

    def list_tool_runs(self, execution_id: UUID) -> list[ToolRun]:
        self.get_execution(execution_id)
        statement = (
            select(ToolRun)
            .where(ToolRun.execution_id == execution_id)
            .order_by(ToolRun.started_at, ToolRun.tool_name, ToolRun.id)
        )
        return list(self.db.scalars(statement).all())

    def list_artifacts(self, execution_id: UUID) -> list[dict]:
        self.get_execution(execution_id)
        statement = (
            select(Artifact, ToolRun.tool_name)
            .join(ToolRun, ToolRun.id == Artifact.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
            .order_by(Artifact.created_at.desc(), Artifact.logical_name, Artifact.id)
        )
        return [
            {
                "id": artifact.id,
                "tool_run_id": artifact.tool_run_id,
                "tool_name": tool_name,
                "artifact_type": artifact.artifact_type,
                "logical_name": artifact.logical_name,
                "storage_uri": artifact.storage_uri,
                "sha256": artifact.sha256,
                "size_bytes": artifact.size_bytes,
                "retention_policy": artifact.retention_policy,
                "created_at": artifact.created_at,
            }
            for artifact, tool_name in self.db.execute(statement).all()
        ]

    def list_artifacts_with_evidence(self, execution_id: UUID) -> list[Artifact]:
        self.get_execution(execution_id)
        statement = (
            select(Artifact)
            .options(selectinload(Artifact.tool_run))
            .join(ToolRun, ToolRun.id == Artifact.tool_run_id)
            .where(
                ToolRun.execution_id == execution_id,
                Artifact.evidence.is_not(None),
            )
            .order_by(Artifact.created_at, Artifact.logical_name, Artifact.id)
        )
        return list(self.db.scalars(statement).all())

    def get_artifact_with_evidence(self, execution_id: UUID, artifact_id: UUID) -> Artifact:
        statement = (
            select(Artifact)
            .options(undefer(Artifact.evidence))
            .join(ToolRun, ToolRun.id == Artifact.tool_run_id)
            .where(
                ToolRun.execution_id == execution_id,
                Artifact.id == artifact_id,
                Artifact.evidence.is_not(None),
            )
        )
        artifact = self.db.scalars(statement).one_or_none()
        if artifact is None:
            raise EntityNotFoundError("artifact_evidence", str(artifact_id))
        return artifact

    @staticmethod
    def _with_counts(execution: AnalysisExecution, tool_count: int, artifact_count: int) -> dict:
        return {
            "id": execution.id,
            "project_id": execution.project_id,
            "vulnerability_bundle_id": execution.vulnerability_bundle_id,
            "execution_type": execution.execution_type,
            "pipeline_id": execution.pipeline_id,
            "build_number": execution.build_number,
            "branch": execution.branch,
            "commit_sha": execution.commit_sha,
            "started_at": execution.started_at,
            "finished_at": execution.finished_at,
            "status": execution.status,
            "trigger_type": execution.trigger_type,
            "notes": execution.notes,
            "tool_runs_count": int(tool_count or 0),
            "artifacts_count": int(artifact_count or 0),
        }
