from __future__ import annotations

from ingestor.parsers.cyclonedx import parse_cyclonedx_components
from ingestor.parsers.cyclonedx_vex import parse_cyclonedx_vex
from ingestor.parsers.emba import parse_f50_aggregator


def test_emba_sbom_no_vulns(fixtures_dir):
    path = fixtures_dir / "emba" / "SBOM" / "EMBA_cyclonedx_sbom.json"
    components = parse_cyclonedx_components(path, source_type="emba_sbom", tool_name="emba")
    assert components


def test_emba_plain_sbom_does_not_generate_findings_when_vulnerabilities_empty(fixtures_dir):
    path = fixtures_dir / "emba" / "SBOM" / "EMBA_cyclonedx_sbom.json"
    components, vulnerabilities, findings = parse_cyclonedx_vex(path)
    assert components
    assert vulnerabilities == []
    assert findings == []


def test_emba_f50_no_modules(fixtures_dir):
    path = fixtures_dir / "emba" / "f50_base_aggregator.csv"
    summary = parse_f50_aggregator(path)
    assert summary is not None
    assert summary.modules_executed is None
