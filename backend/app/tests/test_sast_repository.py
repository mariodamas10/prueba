from uuid import UUID

from sqlalchemy.dialects import postgresql
from sqlalchemy.sql import Select

from app.repositories.sast_repository import SastRepository


EXECUTION_ID = UUID("0f056859-1995-4137-8b39-a64a227e05a3")


def _compile(statement: Select) -> str:
    return str(statement.compile(dialect=postgresql.dialect()))


def test_sast_id_query_without_location_filter_does_not_use_distinct() -> None:
    sql = _compile(SastRepository._build_id_statement(execution_id=EXECUTION_ID))

    assert "SELECT DISTINCT" not in sql
    assert "ORDER BY sast_finding.severity, sast_finding.rule_id, sast_finding.id" in sql


def test_sast_id_query_uses_finding_status_when_no_triage_override() -> None:
    sql = _compile(
        SastRepository._build_id_statement(
            execution_id=EXECUTION_ID,
            status="unreviewed",
        )
    )

    assert "LEFT OUTER JOIN finding_triage" in sql
    assert "coalesce(finding_triage.status, sast_finding.status)" in sql


def test_sast_id_query_with_location_filter_groups_unique_findings() -> None:
    sql = _compile(
        SastRepository._build_id_statement(
            execution_id=EXECUTION_ID,
            file_path="src/main.c",
        )
    )

    assert "JOIN sast_finding_location" in sql
    assert "GROUP BY sast_finding.id, sast_finding.severity, sast_finding.rule_id" in sql
    assert "ORDER BY" in sql
