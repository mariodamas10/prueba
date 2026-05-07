from __future__ import annotations

from ingestor.parsers.owaspdc import parse_owasp_dependency_check


def test_owaspdc_parser(fixtures_dir):
    path = fixtures_dir / "sca" / "owaspdc.json"
    components, vulnerabilities, findings = parse_owasp_dependency_check(path)
    assert components
    assert vulnerabilities == []
    assert findings == []
