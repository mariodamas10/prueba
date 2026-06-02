from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models import AnalysisExecution, ScaFinding
from app.integrations.gitlab import GitLabClient, GitLabConfigurationError, GitLabIssue, GitLabRequestError
from app.repositories.cve_monitor_repository import CveMonitorRepository
from app.repositories.finding_triage_repository import FINDING_TYPE_SCA, FindingTriageRepository


logger = logging.getLogger(__name__)

FINGERPRINT_MARKER = "devsecops:fingerprint="
CVE_MARKER = "devsecops:cve="
DEFAULT_LABELS = ["devsecops", "cve-monitor"]
ISSUE_SEVERITIES = ("critical", "high")
PENDING_TRIAGE_STATUSES = ("new", "unreviewed")


@dataclass(frozen=True)
class IssueSyncResult:
    created: int
    reused: int
    skipped: int


@dataclass(frozen=True)
class CveIssueCandidate:
    cve: str
    findings: list[ScaFinding]

    @property
    def fingerprints(self) -> list[str]:
        return sorted({finding.fingerprint for finding in self.findings if finding.fingerprint})

    @property
    def max_severity(self) -> str:
        return min(
            (finding.reported_severity or "unknown" for finding in self.findings),
            key=lambda severity: SEVERITY_RANK.get(severity, SEVERITY_RANK["unknown"]),
        )


SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "negligible": 5,
    "unknown": 6,
}


class GitLabIssueSyncService:
    def __init__(
        self,
        *,
        db: Session,
        gitlab_client: GitLabClient | None,
        labels: list[str],
        monitor_repository: CveMonitorRepository | None = None,
        triage_repository: FindingTriageRepository | None = None,
    ) -> None:
        self.db = db
        self.gitlab_client = gitlab_client
        self.labels = labels or DEFAULT_LABELS
        self.monitor_repository = monitor_repository or CveMonitorRepository(db)
        self.triage_repository = triage_repository or FindingTriageRepository(db)

    @classmethod
    def from_settings(cls, db: Session, settings: Settings) -> "GitLabIssueSyncService":
        try:
            client = (
                GitLabClient(
                    base_url=settings.gitlab_base_url or "",
                    project_id=settings.gitlab_project_id or "",
                    access_token=settings.gitlab_access_token or "",
                )
                if settings.gitlab_base_url and settings.gitlab_project_id and settings.gitlab_access_token
                else None
            )
        except GitLabConfigurationError:
            client = None
        return cls(db=db, gitlab_client=client, labels=settings.gitlab_issue_label_list or DEFAULT_LABELS)

    def sync_for_offline_reanalysis(self, execution: AnalysisExecution) -> IssueSyncResult:
        if self.gitlab_client is None:
            logger.info("GitLab issue sync skipped: GitLab integration is not configured")
            return IssueSyncResult(created=0, reused=0, skipped=0)
        if execution.execution_type != "offline_reanalysis":
            return IssueSyncResult(created=0, reused=0, skipped=0)

        visible_findings = self.monitor_repository.visible_findings_for_monitor_execution(execution)
        candidates = _group_findings_by_cve(self._issueable_findings(execution, visible_findings))
        created = 0
        reused = 0
        skipped = 0

        for candidate in candidates:
            try:
                if self._find_existing_issue(candidate):
                    reused += 1
                    continue

                self.gitlab_client.create_issue(
                    title=_issue_title(candidate),
                    description=_issue_description(execution, candidate),
                    labels=_issue_labels(self.labels, candidate),
                )
                created += 1
            except GitLabRequestError as exc:
                skipped += 1
                logger.warning("GitLab issue sync skipped %s: %s", candidate.cve, exc)

        return IssueSyncResult(created=created, reused=reused, skipped=skipped)

    def _find_existing_issue(self, candidate: CveIssueCandidate) -> GitLabIssue | None:
        for fingerprint in candidate.fingerprints:
            issue = self._find_issue_by_marker(FINGERPRINT_MARKER, fingerprint)
            if issue:
                return issue

        issue = self._find_issue_by_marker(CVE_MARKER, candidate.cve)
        if issue:
            return issue

        return None

    def _issueable_findings(
        self,
        execution: AnalysisExecution,
        findings: list[ScaFinding],
    ) -> list[ScaFinding]:
        fingerprints = [finding.fingerprint for finding in findings if finding.fingerprint is not None]
        triage_by_fingerprint = self.triage_repository.get_by_fingerprints(
            project_id=execution.project_id,
            finding_type=FINDING_TYPE_SCA,
            fingerprints=fingerprints,
        )

        issueable_findings: list[ScaFinding] = []
        for finding in findings:
            triage = triage_by_fingerprint.get(finding.fingerprint or "")
            status = triage.status if triage else finding.status
            if finding.reported_severity in ISSUE_SEVERITIES and status in PENDING_TRIAGE_STATUSES:
                issueable_findings.append(finding)
        return issueable_findings

    def _find_issue_by_marker(self, marker: str, value: str) -> GitLabIssue | None:
        if self.gitlab_client is None:
            return None
        expected = _marker(marker, value)
        for issue in self.gitlab_client.search_open_issues(value):
            haystack = f"{issue.title}\n{issue.description}"
            if expected in haystack:
                return issue
        return None


def _group_findings_by_cve(findings: list[ScaFinding]) -> list[CveIssueCandidate]:
    by_cve: dict[str, list[ScaFinding]] = defaultdict(list)
    for finding in findings:
        cve = finding.vulnerability.vulnerability_id if finding.vulnerability else None
        if cve:
            by_cve[cve].append(finding)
    return [
        CveIssueCandidate(cve=cve, findings=cve_findings)
        for cve, cve_findings in sorted(by_cve.items())
    ]


def _issue_title(candidate: CveIssueCandidate) -> str:
    if len(candidate.findings) == 1:
        component = candidate.findings[0].component
        name = component.name if component else "unknown"
        version = component.version if component and component.version else "unknown"
        return f"[DevSecOps][CVE] {candidate.cve} en {name}@{version}"
    return f"[DevSecOps][CVE] {candidate.cve} en {len(candidate.findings)} componentes"


def _issue_description(execution: AnalysisExecution, candidate: CveIssueCandidate) -> str:
    components = "\n".join(
        _component_line(finding)
        for finding in sorted(candidate.findings, key=_component_key)
    )
    fingerprints = "\n".join(_marker(FINGERPRINT_MARKER, fingerprint) for fingerprint in candidate.fingerprints)
    references = _reference_lines(candidate)

    return "\n".join(
        [
            "## CVE detectada por DevSecOps",
            "",
            f"- CVE: `{candidate.cve}`",
            f"- Severidad maxima: `{candidate.max_severity}`",
            f"- Build CI reevaluado: `{_build_label(execution.source_build_number)}`",
            f"- Build monitorizacion: `{execution.build_number or 'N/A'}`",
            "",
            "## Componentes afectados",
            components or "- Sin componentes asociados.",
            "",
            "## Referencias",
            references or "- Sin referencias externas normalizadas.",
            "",
            "## Identidad de deduplicacion",
            _marker(CVE_MARKER, candidate.cve),
            fingerprints,
        ]
    )


def _reference_lines(candidate: CveIssueCandidate) -> str:
    urls = []
    for finding in candidate.findings:
        vuln = finding.vulnerability
        if not vuln:
            continue
        if vuln.data_source_url:
            urls.append(vuln.data_source_url)
        if isinstance(vuln.reference_urls, list):
            urls.extend(str(url) for url in vuln.reference_urls if url)
    return "\n".join(f"- {url}" for url in sorted(set(urls)))


def _issue_labels(base_labels: list[str], candidate: CveIssueCandidate) -> list[str]:
    labels = [label for label in base_labels if label]
    severity_label = f"severity::{candidate.max_severity}"
    return sorted(set([*labels, severity_label]))


def _marker(prefix: str, value: str) -> str:
    return f"<!-- {prefix}{value.strip()} -->"


def _component_line(finding: ScaFinding) -> str:
    component = finding.component
    cpe = component.cpe.strip() if component and component.cpe else None
    cpe_suffix = f", CPE `{cpe}`" if cpe else ""
    return (
        f"- `{_component_key(finding)}` "
        f"fase `{finding.detection_phase}`, severidad `{finding.reported_severity}`"
        f"{cpe_suffix}"
    )


def _build_label(build_number: int | None) -> str:
    return f"#{build_number}" if build_number is not None else "N/A"


def _component_key(finding: ScaFinding) -> str:
    component = finding.component
    name = component.name if component else "unknown"
    version = component.version if component and component.version else "unknown"
    return f"{name.strip().lower()}@{version.strip().lower()}"
