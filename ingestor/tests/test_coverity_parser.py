from __future__ import annotations

from ingestor.parsers.coverity import parse_coverity_sast


def test_coverity_sast_parser(fixtures_dir):
    path = fixtures_dir / "sast" / "coverity-standard.json"
    findings = parse_coverity_sast(path)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "USE_AFTER_FREE"
    assert finding.locations
