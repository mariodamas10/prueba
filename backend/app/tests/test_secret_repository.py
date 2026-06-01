from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy.dialects import postgresql
from sqlalchemy.sql import Select

from app.db.models import AnalysisExecution
from app.repositories.secret_repository import SecretRepository


EXECUTION_ID = UUID("0f056859-1995-4137-8b39-a64a227e05a3")


def _compile(statement: Select) -> str:
    return str(
        statement.compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )


class _ScalarsResult:
    def all(self):
        return []


class _DbStub:
    def __init__(self) -> None:
        self.statement = None

    def scalars(self, statement):
        self.statement = statement
        return _ScalarsResult()


def test_secret_id_query_filters_by_location_and_triage_status() -> None:
    sql = _compile(
        SecretRepository._build_id_statement(
            execution_id=EXECUTION_ID,
            file_path="src/config",
            status="new",
        )
    )

    assert "JOIN tool_run" in sql
    assert "LEFT OUTER JOIN finding_triage" in sql
    assert "secret_finding.file_path ILIKE" in sql
    assert "coalesce(finding_triage.status" in sql


def test_secret_paths_are_compacted_for_breakdowns() -> None:
    assert SecretRepository._compact_path("src/config/credentials.c", 2) == ".../config/credentials.c"
    assert SecretRepository._compact_path("credentials.c", 2) == "credentials.c"


def test_secret_trend_only_uses_ci_pipeline_executions() -> None:
    db = _DbStub()
    repository = SecretRepository(db)
    execution = AnalysisExecution(
        id=UUID("11111111-1111-4111-8111-111111111111"),
        project_id=UUID("22222222-2222-4222-8222-222222222222"),
        execution_type="ci_pipeline",
        branch="main",
        started_at=datetime(2026, 5, 29, tzinfo=timezone.utc),
    )

    repository.trend(execution)

    assert "analysis_execution.execution_type = 'ci_pipeline'" in _compile(db.statement)
