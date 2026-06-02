from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

from app.repositories.cve_monitor_repository import CveMonitorRepository


class _FakeSession:
    def __init__(self) -> None:
        self.statements = []

    def scalar(self, statement):
        self.statements.append(statement)
        return "previous-ci-execution"


def test_comparison_execution_fallback_uses_previous_ci_only() -> None:
    db = _FakeSession()
    repository = CveMonitorRepository(db)
    monitor_execution = SimpleNamespace(
        project_id=uuid4(),
        execution_type="offline_reanalysis",
        source_build_number=None,
        source_pipeline_id=None,
        started_at=datetime(2026, 6, 2, 8, 35, tzinfo=timezone.utc),
    )

    comparison = repository._comparison_execution(monitor_execution)

    assert comparison == "previous-ci-execution"
    fallback_statement = db.statements[-1]
    assert fallback_statement.compile().params["execution_type_1"] == "ci_pipeline"
