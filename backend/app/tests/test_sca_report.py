from app.reports.sca_report import first_reference_url, group_sca_findings


def _finding(component: str, version: str, cve: str, severity: str) -> dict:
    return {
        "component": {"name": component, "version": version},
        "fix_available": False,
        "reported_severity": severity,
        "vulnerability": {"vulnerability_id": cve},
    }


def test_sca_report_groups_findings_by_component_and_version() -> None:
    groups = group_sca_findings(
        [
            _finding("openssl", "3.0.1", "CVE-2024-0001", "high"),
            _finding("openssl", "3.0.1", "CVE-2024-0002", "critical"),
            _finding("zlib", "1.2.11", "CVE-2023-0001", "medium"),
        ]
    )

    assert [group["name"] for group in groups] == ["openssl", "zlib"]
    assert groups[0]["version"] == "3.0.1"
    assert groups[0]["total"] == 2
    assert groups[0]["highest_severity"] == "critical"


def test_sca_report_uses_first_vulnerability_reference_url() -> None:
    assert first_reference_url(
        {
            "reference_urls": ["https://example.test/first", "https://example.test/second"],
            "data_source_url": "https://example.test/fallback",
        }
    ) == "https://example.test/first"


def test_sca_report_reference_url_falls_back_to_data_source_url() -> None:
    assert first_reference_url(
        {
            "reference_urls": None,
            "data_source_url": "https://example.test/source",
        }
    ) == "https://example.test/source"
