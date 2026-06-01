from datetime import UTC, datetime

from app.reports.cve_monitor_report import build_cve_monitor_report_filename


def test_cve_monitor_report_filename_uses_project_build_and_date() -> None:
    filename = build_cve_monitor_report_filename(
        {"project_name": "Proyecto Demo", "build_number": 72},
        generated_at=datetime(2026, 5, 26, tzinfo=UTC),
    )

    assert filename == "Proyecto_Demo_MONITOR_CVE_72_20260526.pdf"
