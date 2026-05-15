from __future__ import annotations

from ingestor.parsers.grype import parse_grype


def test_grype_empty_matches(fixtures_dir):
    path = fixtures_dir / "sca" / "grype-source.json"
    components, vulnerabilities, findings = parse_grype(path, detection_phase="sbom")
    assert findings == []
    assert vulnerabilities == []


def test_grype_manual_manifest_matches(fixtures_dir):
    path = fixtures_dir / "sca" / "grype-manual-manifest.json"
    components, vulnerabilities, findings = parse_grype(path, detection_phase="sbom")
    assert components
    assert vulnerabilities
    assert findings
    vulnerability = vulnerabilities[0]
    assert vulnerability.description == "Example vulnerability"
    assert vulnerability.epss_score == 0.92544
    assert vulnerability.epss_percentile == 0.99744
    assert vulnerability.cwe_ids == "CWE-787,CWE-120"
    assert vulnerability.data_source_url == "https://nvd.nist.gov/vuln/detail/CVE-2020-0001"
    assert vulnerability.reference_urls == (
        "https://nvd.nist.gov/vuln/detail/CVE-2020-0001",
        "https://example.test/advisory/CVE-2020-0001",
    )
    assert vulnerability.risk_score == 86.99136
