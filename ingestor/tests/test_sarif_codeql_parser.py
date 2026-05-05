from __future__ import annotations

from ingestor.parsers.sarif_codeql import parse_sarif_codeql


def test_codeql_sarif_parser(fixtures_dir):
    path = fixtures_dir / "sast" / "codeql.sarif"
    findings = parse_sarif_codeql(path)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "cpp/use-after-free"
    assert finding.locations
