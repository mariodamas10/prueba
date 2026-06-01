from __future__ import annotations

from ingestor.parsers.gitleaks import parse_gitleaks


def test_gitleaks_parser(fixtures_dir):
    path = fixtures_dir / "sast" / "gitleaks.json"
    findings = parse_gitleaks(path)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.detector == "generic-api-key"
    assert finding.fingerprint is not None
    assert len(finding.fingerprint) == 64
    assert finding.fingerprint_algorithm == "secret-native-v1:gitleaks:Fingerprint"
