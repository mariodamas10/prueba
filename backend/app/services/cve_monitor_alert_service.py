from collections import Counter
from uuid import UUID

from sqlalchemy.orm import Session

from app.db.models import AnalysisExecution, ScaFinding
from app.repositories.cve_monitor_alert_repository import CveMonitorAlertRepository
from app.repositories.cve_monitor_repository import CveMonitorRepository
from app.repositories.finding_triage_repository import FINDING_TYPE_SCA, FindingTriageRepository


ALERT_KIND_CVE_MONITOR_HIGH_RISK = "cve_monitor_high_risk"
HIGH_RISK_SEVERITIES = ("critical", "high")
PENDING_TRIAGE_STATUSES = ("new", "unreviewed")
SEVERITY_RANK = {"critical": 0, "high": 1}


class CveMonitorAlertService:
    def __init__(self, db: Session) -> None:
        self.db = db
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
            pending_findings = self._pending_triage_findings(execution, findings)
            alert = self._alert_for_execution(execution, pending_findings)
            if alert:
                alerts.append(alert)
        return alerts

    def list_alerts_for_execution(self, execution: AnalysisExecution) -> list[dict]:
        findings = self.monitor_repository.visible_findings_for_monitor_execution(execution)
        pending_findings = self._pending_triage_findings(execution, findings)
        alert = self._alert_for_execution(execution, pending_findings)
        return [alert] if alert else []

    def _pending_triage_findings(
        self,
        execution: AnalysisExecution,
        findings: list[ScaFinding],
    ) -> list[ScaFinding]:
        fingerprints = [finding.fingerprint for finding in findings if finding.fingerprint is not None]
        triage_by_fingerprint = FindingTriageRepository(self.db).get_by_fingerprints(
            project_id=execution.project_id,
            finding_type=FINDING_TYPE_SCA,
            fingerprints=fingerprints,
        )

        pending_findings: list[ScaFinding] = []
        for finding in findings:
            triage = triage_by_fingerprint.get(finding.fingerprint or "")
            status = triage.status if triage else finding.status
            if status in PENDING_TRIAGE_STATUSES:
                pending_findings.append(finding)
        return pending_findings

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
