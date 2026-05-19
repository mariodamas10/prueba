from uuid import UUID

from sqlalchemy.dialects import postgresql
from sqlalchemy.sql import Select

from app.repositories.secret_repository import SecretRepository


EXECUTION_ID = UUID("0f056859-1995-4137-8b39-a64a227e05a3")


def _compile(statement: Select) -> str:
    return str(statement.compile(dialect=postgresql.dialect()))


def test_secret_id_query_filters_by_location_and_redaction_state() -> None:
    sql = _compile(
        SecretRepository._build_id_statement(
            execution_id=EXECUTION_ID,
            file_path="src/config",
            redaction_state="pending",
            status="new",
        )
    )

    assert "JOIN tool_run" in sql
    assert "secret_finding.file_path ILIKE" in sql
    assert "secret_finding.redaction_state =" in sql
    assert "secret_finding.status =" in sql


def test_secret_paths_are_compacted_for_breakdowns() -> None:
    assert SecretRepository._compact_path("src/config/credentials.c", 2) == ".../config/credentials.c"
    assert SecretRepository._compact_path("credentials.c", 2) == "credentials.c"
