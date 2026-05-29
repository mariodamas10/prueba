from __future__ import annotations

from types import SimpleNamespace

from ingestor.execution_persistence import _persist_vulnerabilities
from ingestor.models import NormalizedVulnerability


def _vulnerability(vulnerability_id: str, source: str) -> NormalizedVulnerability:
    return NormalizedVulnerability(
        vulnerability_id=vulnerability_id,
        source=source,
        description=None,
        base_severity="high",
        cvss_score=None,
        epss_score=None,
        epss_percentile=None,
        cwe_ids=None,
    )


def test_persist_vulnerabilities_deduplicates_cves_across_sources():
    calls = []

    def upsert_vulnerability(cursor, **kwargs):
        calls.append(kwargs)
        return f"vulnerability-{len(calls)}"

    parsed = SimpleNamespace(
        vulnerabilities=[
            _vulnerability("CVE-2024-0001", "nvd"),
            _vulnerability("cve-2024-0001", "unknown"),
        ]
    )
    hooks = SimpleNamespace(upsert_vulnerability=upsert_vulnerability)

    vulnerability_ids = _persist_vulnerabilities(None, parsed, hooks)

    assert len(calls) == 1
    assert vulnerability_ids["nvd|CVE-2024-0001"] == "vulnerability-1"
    assert vulnerability_ids["unknown|cve-2024-0001"] == "vulnerability-1"
