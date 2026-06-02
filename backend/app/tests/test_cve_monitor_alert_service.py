from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

from app.services.cve_monitor_alert_service import CveMonitorAlertService


def _finding(severity: str, cve: str):
    return SimpleNamespace(
        reported_severity=severity,
        vulnerability=SimpleNamespace(vulnerability_id=cve),
    )


def test_cve_monitor_alert_groups_new_critical_and_high_findings() -> None:
    execution_id = uuid4()
    project_id = uuid4()
    execution = SimpleNamespace(
        id=execution_id,
        project_id=project_id,
        build_number=35,
        trigger_type="manual",
        started_at=datetime(2026, 6, 2, 8, 30, tzinfo=timezone.utc),
        finished_at=datetime(2026, 6, 2, 8, 35, tzinfo=timezone.utc),
    )

    alert = CveMonitorAlertService._alert_for_execution(
        execution,
        [
            _finding("critical", "CVE-2026-0001"),
            _finding("high", "CVE-2026-0002"),
            _finding("medium", "CVE-2026-0003"),
        ],
    )

    assert alert is not None
    assert alert["id"] == f"cve-monitor:{execution_id}:critical-high"
    assert alert["kind"] == "cve_monitor_high_risk"
    assert alert["severity"] == "critical"
    assert alert["project_id"] == project_id
    assert alert["execution_id"] == execution_id
    assert alert["trigger_type"] == "manual"
    assert alert["counts"] == {"critical": 1, "high": 1, "total": 2}
    assert alert["cves"] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert alert["route"] == "monitor"
    assert alert["filters"]["execution_id"] == str(execution_id)


def test_cve_monitor_alert_ignores_medium_only_findings() -> None:
    execution = SimpleNamespace(
        id=uuid4(),
        project_id=uuid4(),
        build_number=35,
        trigger_type="scheduled",
        started_at=datetime(2026, 6, 2, 8, 30, tzinfo=timezone.utc),
        finished_at=None,
    )

    alert = CveMonitorAlertService._alert_for_execution(
        execution,
        [_finding("medium", "CVE-2026-0003")],
    )

    assert alert is None
