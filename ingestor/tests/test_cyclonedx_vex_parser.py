from __future__ import annotations

from ingestor.parsers.cyclonedx_vex import parse_cyclonedx_vex


def test_cyclonedx_vex_parser(fixtures_dir):
    path = fixtures_dir / "emba" / "SBOM" / "EMBA_cyclonedx_vex_sbom.json"
    components, vulnerabilities, findings = parse_cyclonedx_vex(path)
    assert components
    assert vulnerabilities
    assert findings
    assert findings[0].detection_phase == "firmware"
