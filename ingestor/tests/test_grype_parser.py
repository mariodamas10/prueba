from __future__ import annotations

import json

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
    assert vulnerability.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
    assert vulnerability.epss_score == 0.92544
    assert vulnerability.epss_percentile == 0.99744
    assert vulnerability.cwe_ids == "CWE-787,CWE-120"
    assert vulnerability.data_source_url == "https://nvd.nist.gov/vuln/detail/CVE-2020-0001"
    assert vulnerability.reference_urls == (
        "https://nvd.nist.gov/vuln/detail/CVE-2020-0001",
        "https://example.test/advisory/CVE-2020-0001",
    )
    assert vulnerability.risk_score == 86.99136


def test_grype_reads_plural_artifact_cpes(tmp_path):
    payload = {
        "matches": [
            {
                "vulnerability": {"id": "CVE-2026-0001", "severity": "Medium"},
                "artifact": {
                    "name": "openssh",
                    "version": "8.0p1",
                    "purl": "",
                    "cpes": ["cpe:2.3:a:openbsd:openssh:8.0:p1:*:*:*:*:*:*"],
                },
                "matchDetails": [{"type": "cpe-match"}],
            }
        ]
    }
    path = tmp_path / "grype.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    components, _vulnerabilities, findings = parse_grype(path, detection_phase="sbom")

    assert components[0].purl is None
    assert components[0].cpe == "cpe:2.3:a:openbsd:openssh:8.0:p1:*:*:*:*:*:*"
    assert findings[0].component_raw_id == components[0].raw_id


def test_grype_preserves_all_structured_match_details(tmp_path):
    payload = {
        "matches": [
            {
                "vulnerability": {"id": "CVE-2026-0002", "severity": "High"},
                "artifact": {"name": "curl", "version": "8.10.0"},
                "matchDetails": [
                    {
                        "type": "cpe-match",
                        "matcher": "stock",
                        "searchedBy": {"cpes": ["cpe:2.3:a:haxx:curl:8.10.0:*:*:*:*:*:*:*"]},
                        "found": {
                            "cpes": ["cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*"],
                            "versionConstraint": ">= 8.0.0, < 8.11.1",
                        },
                    },
                    {
                        "type": "exact-direct-match",
                        "matcher": "dpkg",
                        "found": {"versionConstraint": "< 8.11.1"},
                    },
                ],
            }
        ]
    }
    path = tmp_path / "grype.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    _components, _vulnerabilities, findings = parse_grype(path, detection_phase="sbom")

    assert findings[0].match_type == "cpe-match"
    assert findings[0].scanner_evidence == payload["matches"][0]["matchDetails"]
