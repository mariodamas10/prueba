from datetime import UTC, datetime
from types import SimpleNamespace

from app.reports.sca_report import (
    build_sca_report_filename,
    build_component_summary_rows,
    components_without_findings,
    group_sca_findings,
)
from app.reports.common import (
    nist_vulnerability_url,
)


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


def test_sca_report_uses_nist_vulnerability_url() -> None:
    assert nist_vulnerability_url({"vulnerability_id": "CVE-2024-0001"}) == (
        "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"
    )


def test_sca_report_nist_vulnerability_url_handles_missing_id() -> None:
    assert nist_vulnerability_url({"vulnerability_id": None}) is None


def test_sca_report_builds_component_summary_rows() -> None:
    groups = group_sca_findings(
        [
            _finding("openssl", "3.0.1", "CVE-2024-0001", "high"),
            _finding("openssl", "3.0.1", "CVE-2024-0002", "critical"),
        ]
    )

    assert build_component_summary_rows(groups) == [
        {
            "name": "openssl",
            "version": "3.0.1",
            "critical": 1,
            "high": 1,
            "medium": 0,
            "low": 0,
            "total": 2,
        }
    ]


def test_sca_report_lists_components_without_findings() -> None:
    groups = group_sca_findings([_finding("openssl", "3.0.1", "CVE-2024-0001", "high")])
    components = [
        SimpleNamespace(name="openssl", version="3.0.1"),
        SimpleNamespace(name="zlib", version="1.2.11"),
    ]

    assert components_without_findings(components, groups) == [
        {"name": "zlib", "version": "1.2.11"}
    ]


def test_sca_report_displays_unknown_component_version_as_missing() -> None:
    components = [SimpleNamespace(name="zlib", version="unknown")]

    assert components_without_findings(components, []) == [
        {"name": "zlib", "version": "(sin versión)"}
    ]


def test_sca_report_filename_uses_project_build_and_date() -> None:
    filename = build_sca_report_filename(
        {"project_name": "Proyecto Demo", "build_number": 72},
        generated_at=datetime(2026, 5, 26, tzinfo=UTC),
    )

    assert filename == "Proyecto_Demo_SCA_72_20260526.pdf"
