from datetime import UTC, datetime

from app.reports.sast_report import (
    build_cwe_summary_rows,
    build_sast_report_filename,
    line_range,
    split_cwes,
)
from app.reports.common import format_datetime


def test_sast_report_splits_cwes() -> None:
    assert split_cwes("CWE-79, CWE-89;CWE-20") == ["CWE-79", "CWE-89", "CWE-20"]


def test_sast_report_uses_placeholder_for_missing_cwe() -> None:
    assert split_cwes(None) == ["Sin CWE"]


def test_sast_report_builds_cwe_summary_rows() -> None:
    rows = build_cwe_summary_rows(
        [
            {"cwe_ids": "CWE-79", "severity": "high"},
            {"cwe_ids": "CWE-79, CWE-20", "severity": "critical"},
            {"cwe_ids": "CWE-20", "severity": "medium"},
        ]
    )

    assert rows == [
        {"cwe": "CWE-20", "critical": 1, "high": 0, "medium": 1, "low": 0, "total": 2},
        {"cwe": "CWE-79", "critical": 1, "high": 1, "medium": 0, "low": 0, "total": 2},
    ]


def test_sast_report_formats_line_range() -> None:
    assert line_range({"start_line": 10, "end_line": 12}) == "10-12"
    assert line_range({"start_line": 10, "end_line": 10}) == "10"


def test_sast_report_filename_uses_project_build_and_date() -> None:
    filename = build_sast_report_filename(
        {"project_name": "Proyecto Demo", "build_number": 72},
        generated_at=datetime(2026, 5, 26, tzinfo=UTC),
    )

    assert filename == "Proyecto_Demo_SAST_72_20260526.pdf"


def test_report_datetime_is_rendered_in_madrid_timezone() -> None:
    assert format_datetime(datetime(2026, 5, 26, 10, 15, tzinfo=UTC)) == "26/05/2026 12:15"
