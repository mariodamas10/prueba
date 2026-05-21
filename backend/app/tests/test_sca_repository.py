from uuid import UUID

from sqlalchemy.dialects import postgresql
from sqlalchemy.sql import Select

from app.repositories.sca_repository import ScaRepository


EXECUTION_ID = UUID("0f056859-1995-4137-8b39-a64a227e05a3")


def _compile(statement: Select) -> str:
    return str(
        statement.compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )


def test_sca_id_query_can_filter_by_component_build_inclusion() -> None:
    sql = _compile(
        ScaRepository._build_id_statement(
            execution_id=EXECUTION_ID,
            included_in_product_build=False,
        )
    )

    assert "JOIN product_component" in sql
    assert "product_component.included_in_product_build = false" in sql


def test_sca_id_query_can_filter_by_runtime_inclusion() -> None:
    sql = _compile(
        ScaRepository._build_id_statement(
            execution_id=EXECUTION_ID,
            included_in_runtime_artifact=True,
        )
    )

    assert "product_component.included_in_runtime_artifact = true" in sql


def test_sca_id_query_uses_persisted_fingerprint_for_triage_status() -> None:
    sql = _compile(
        ScaRepository._build_id_statement(
            execution_id=EXECUTION_ID,
            status="false_positive",
        )
    )

    assert "LEFT OUTER JOIN finding_triage" in sql
    assert "sca_finding.fingerprint" in sql
    assert "coalesce(finding_triage.status, sca_finding.status)" in sql
