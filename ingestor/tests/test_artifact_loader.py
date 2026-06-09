from __future__ import annotations

from psycopg.types.json import Jsonb

from ingestor.loaders.artifact_loader import register_artifact


class FakeCursor:
    def __init__(self) -> None:
        self.statement = ""
        self.params = ()

    def execute(self, statement, params) -> None:
        self.statement = statement
        self.params = params

    def fetchone(self):
        return ("artifact-id",)


def test_register_artifact_adapts_evidence_as_jsonb():
    cursor = FakeCursor()
    evidence = {
        "schema_version": 1,
        "format": "json",
        "media_type": "application/json",
        "content": {"result": "ok"},
    }

    artifact_id = register_artifact(
        cursor,
        tool_run_id="tool-run-id",
        artifact_type="json",
        logical_name="report.json",
        storage_uri="/results/report.json",
        sha256="a" * 64,
        size_bytes=42,
        evidence=evidence,
    )

    assert artifact_id == "artifact-id"
    assert "evidence" in cursor.statement
    assert isinstance(cursor.params[6], Jsonb)
    assert cursor.params[6].obj == evidence
