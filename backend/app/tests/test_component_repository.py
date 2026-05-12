from uuid import UUID

from sqlalchemy.dialects import postgresql
from sqlalchemy.sql import Select

from app.repositories.component_repository import ComponentRepository, _max_severity


EXECUTION_ID = UUID("0f056859-1995-4137-8b39-a64a227e05a3")


def _compile(statement: Select) -> str:
    return str(
        statement.compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )


def test_component_query_can_filter_by_review_status() -> None:
    sql = _compile(
        ComponentRepository._build_component_statement(
            execution_id=EXECUTION_ID,
            review_status="needs_review",
        )
    )

    assert "product_component.review_status = 'needs_review'" in sql
    assert "ORDER BY product_component.name, product_component.version, product_component.id" in sql


def test_component_query_can_filter_by_runtime_inclusion() -> None:
    sql = _compile(
        ComponentRepository._build_component_statement(
            execution_id=EXECUTION_ID,
            included_in_runtime_artifact=True,
        )
    )

    assert "product_component.included_in_runtime_artifact = true" in sql


def test_component_query_can_filter_by_version_and_purl() -> None:
    sql = _compile(
        ComponentRepository._build_component_statement(
            execution_id=EXECUTION_ID,
            version="1.2",
            purl="pkg:generic",
        )
    )

    assert "product_component.version ILIKE '%%1.2%%'" in sql
    assert "product_component.purl ILIKE '%%pkg:generic%%'" in sql


def test_max_severity_uses_security_order() -> None:
    assert _max_severity(["medium", "high", "low"]) == "high"
    assert _max_severity(["unknown", "critical"]) == "critical"
    assert _max_severity([]) is None
