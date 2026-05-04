from __future__ import annotations

from ingestor.parsers.checksec import parse_checksec


def test_checksec_parser(fixtures_dir):
    path = fixtures_dir / "hardening" / "checksec.json"
    results = parse_checksec(path)
    assert len(results) == 1
    result = results[0]
    assert result.nx is True
    assert result.pie is True
    assert result.relro == "full"
    assert result.canary is True
    assert result.fortify_source is True
    assert result.passed is True
