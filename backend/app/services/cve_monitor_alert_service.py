from collections import Counter
from uuid import UUID

from sqlalchemy.orm import Session

from app.db.models import AnalysisExecution, ScaFinding
from app.repositories.cve_monitor_alert_repository import CveMonitorAlertRepository
from app.repositories.cve_monitor_repository import CveMonitorRepository


ALERT_KIND_CVE_MONITOR_HIGH_RISK = "cve_monitor_high_risk"
HIGH_RISK_SEVERITIES = ("critical", "high")
SEVERITY_RANK = {"critical": 0, "high": 1}


class CveMonitorAlertService:
    def __init__(self, db: Session) -> None:
        self.alert_repository = CveMonitorAlertRepository(db)
        self.monitor_repository = CveMonitorRepository(db)

    def list_alerts(
        self,
        *,
        project_id: UUID | None = None,
        limit: int = 20,
    ) -> list[dict]:
        alerts: list[dict] = []
        for execution in self.alert_repository.latest_monitor_executions(
            project_id=project_id,
            limit=limit,
        ):
            findings = self.monitor_repository.visible_findings_for_monitor_execution(execution)
            alert = self._alert_for_execution(execution, findings)
            if alert:
                alerts.append(alert)
        return alerts

    @staticmethod
    def _alert_for_execution(
        execution: AnalysisExecution,
        findings: list[ScaFinding],
    ) -> dict | None:
        high_risk_findings = [
            finding for finding in findings if finding.reported_severity in HIGH_RISK_SEVERITIES
        ]
        if not high_risk_findings:
            return None

        counts = Counter(finding.reported_severity for finding in high_risk_findings)
        cves = sorted(
            {
                finding.vulnerability.vulnerability_id
                for finding in high_risk_findings
                if finding.vulnerability and finding.vulnerability.vulnerability_id
            }
        )
        severity = min(
            counts,
            key=lambda item: SEVERITY_RANK.get(item, SEVERITY_RANK["high"]),
        )
        total = sum(counts.values())
        build = f"build {execution.build_number}" if execution.build_number is not None else "reanálisis"
        title = "CVEs críticas nuevas" if severity == "critical" else "CVEs altas nuevas"

        return {
            "id": f"cve-monitor:{execution.id}:critical-high",
            "kind": ALERT_KIND_CVE_MONITOR_HIGH_RISK,
            "severity": severity,
            "project_id": execution.project_id,
            "execution_id": execution.id,
            "trigger_type": execution.trigger_type,
            "title": title,
            "message": (
                f"Monitor CVE detectó {total} vulnerabilidades nuevas críticas/altas "
                f"en {build}."
            ),
            "counts": {
                "critical": int(counts.get("critical", 0)),
                "high": int(counts.get("high", 0)),
                "total": int(total),
            },
            "cves": cves[:10],
            "created_at": execution.finished_at or execution.started_at,
            "route": "monitor",
            "filters": {
                "severity": severity,
                "execution_id": str(execution.id),
            },
        }
