from app.reports.sca_report import group_sca_findings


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
