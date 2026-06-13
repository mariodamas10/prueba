from __future__ import annotations

from psycopg.types.json import Jsonb

from ingestor.loaders.sca_loader import insert_sca_finding


class FakeCursor:
    def __init__(self) -> None:
        self.statement = ""
        self.params = ()

    def execute(self, statement, params) -> None:
        self.statement = statement
        self.params = params

    def fetchone(self):
        return ("sca-finding-id",)


def test_insert_sca_finding_adapts_scanner_evidence_as_jsonb():
    cursor = FakeCursor()
    scanner_evidence = [{"type": "exact-direct-match", "searchedBy": "distro"}]

    finding_id = insert_sca_finding(
        cursor,
        tool_run_id="tool-run-id",
        product_component_id="component-id",
        vulnerability_id="vulnerability-id",
        source_evidence_id="evidence-id",
        match_type="exact-direct-match",
        reported_severity="high",
        detection_phase="sbom",
        product_impact=True,
        fix_available=False,
        fix_versions=None,
        scanner_evidence=scanner_evidence,
    )

    assert finding_id == "sca-finding-id"
    assert "scanner_evidence" in cursor.statement
    assert isinstance(cursor.params[13], Jsonb)
    assert cursor.params[13].obj == scanner_evidence


def test_insert_sca_finding_preserves_null_scanner_evidence():
    cursor = FakeCursor()

    insert_sca_finding(
        cursor,
        tool_run_id="tool-run-id",
        product_component_id="component-id",
        vulnerability_id="vulnerability-id",
        source_evidence_id=None,
        match_type="unknown",
        reported_severity="unknown",
        detection_phase="sbom",
        product_impact=False,
        fix_available=False,
        fix_versions=None,
    )

    assert cursor.params[13] is None
