from __future__ import annotations

from ingestor.parsers.grype import parse_grype


def test_grype_empty_matches(fixtures_dir):
    path = fixtures_dir / "sca" / "grype-source.json"
    components, vulnerabilities, findings = parse_grype(path, detection_phase="sbom")
    assert findings == []
    assert vulnerabilities == []


def test_grype_vendor_matches(fixtures_dir):
    path = fixtures_dir / "sca" / "grype-vendor-manifest.json"
    components, vulnerabilities, findings = parse_grype(path, detection_phase="vendoring")
    assert components
    assert vulnerabilities
    assert findings
