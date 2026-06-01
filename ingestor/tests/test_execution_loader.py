from __future__ import annotations

from ingestor.loaders.execution_loader import demote_previous_execution_new_findings


class RecordingCursor:
    def __init__(self):
        self.calls = []

    def execute(self, sql, params):
        self.calls.append((sql, params))


def test_demote_previous_execution_updates_all_finding_tables():
    cursor = RecordingCursor()

    demote_previous_execution_new_findings(
        cursor,
        project_id="project-1",
        current_execution_id="execution-2",
    )

    sql = "\n".join(call[0] for call in cursor.calls)

    assert len(cursor.calls) == 5
    assert all(call[1] == ("project-1", "execution-2") for call in cursor.calls)
    assert "UPDATE sca_finding finding" in sql
    assert "UPDATE sast_finding finding" in sql
    assert "UPDATE secret_finding finding" in sql
    assert "UPDATE compliance_finding finding" in sql
    assert "UPDATE fuzzing_crash crash" in sql
    assert "SET status = 'unreviewed'" in sql
    assert "AND finding.status = 'new'" in sql
