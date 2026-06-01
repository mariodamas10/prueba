from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy.dialects import postgresql

from app.db.models import AnalysisExecution
from app.repositories.sca_analytics_repository import ScaAnalyticsRepository


class _ScalarsResult:
    def all(self):
        return []


class _DbStub:
    def __init__(self) -> None:
        self.statement = None

    def scalars(self, statement):
        self.statement = statement
        return _ScalarsResult()


def _compile(statement) -> str:
    return str(
        statement.compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )


def test_sca_trend_only_uses_ci_pipeline_executions() -> None:
    db = _DbStub()
    repository = ScaAnalyticsRepository(db)
    execution = AnalysisExecution(
        id=UUID("11111111-1111-4111-8111-111111111111"),
        project_id=UUID("22222222-2222-4222-8222-222222222222"),
        execution_type="ci_pipeline",
        branch="main",
        started_at=datetime(2026, 5, 29, tzinfo=timezone.utc),
    )

    repository._trend_executions(execution, days=30)

    sql = _compile(db.statement)
    assert "analysis_execution.execution_type = 'ci_pipeline'" in sql
