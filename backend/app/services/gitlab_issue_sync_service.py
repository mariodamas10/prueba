from __future__ import annotations

import logging
import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, timedelta

from sqlalchemy import select
from sqlalchemy.orm import joinedload
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models import AnalysisExecution, ScaFinding, ToolRun
from app.integrations.gitlab import GitLabClient, GitLabConfigurationError, GitLabIssue, GitLabRequestError
from app.repositories.cve_monitor_repository import CveMonitorRepository
from app.repositories.finding_triage_repository import FINDING_TYPE_SCA, FindingTriageRepository


logger = logging.getLogger(__name__)

FINGERPRINT_MARKER = "devsecops:fingerprint="
CVE_MARKER = "devsecops:cve="
_MARKER_RE = re.compile(r"<!--\s*(devsecops:(?:fingerprint|cve)=[^>]*?)\s*-->")
DEFAULT_LABELS = ["devsecops"]
ISSUE_SEVERITIES = ("critical", "high")
PENDING_TRIAGE_STATUSES = ("new", "unreviewed")
ISSUE_SOURCE_MONITOR = "cve-monitor"
ISSUE_SOURCE_SCA = "sca"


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
            (_normalized_severity(finding.reported_severity) for finding in self.findings),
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
        issue_due_days: int = 7,
        date_provider: Callable[[], date] | None = None,
        monitor_repository: CveMonitorRepository | None = None,
        triage_repository: FindingTriageRepository | None = None,
        sca_findings_loader: Callable[[AnalysisExecution], list[ScaFinding]] | None = None,
    ) -> None:
        self.db = db
        self.gitlab_client = gitlab_client
        self.labels = labels or DEFAULT_LABELS
        self.issue_due_days = max(1, issue_due_days)
        self.date_provider = date_provider or date.today
        self.monitor_repository = monitor_repository or CveMonitorRepository(db)
        self.triage_repository = triage_repository or FindingTriageRepository(db)
        self.sca_findings_loader = sca_findings_loader or self._load_sca_findings_for_execution

    @classmethod
    def from_settings(cls, db: Session, settings: Settings) -> "GitLabIssueSyncService":
        try:
            client = (
                GitLabClient(
                    base_url=settings.gitlab_base_url or "",
                    project_id=settings.gitlab_project_id or "",
                    access_token=settings.gitlab_access_token_value or "",
                )
                if (
                    settings.gitlab_enabled
                    and
                    settings.gitlab_base_url
                    and settings.gitlab_project_id
                    and settings.gitlab_access_token_value
                )
                else None
            )
        except GitLabConfigurationError:
            client = None
        return cls(
            db=db,
            gitlab_client=client,
            labels=settings.gitlab_issue_label_list or DEFAULT_LABELS,
            issue_due_days=settings.gitlab_issue_due_days,
        )

    def sync_for_execution(self, execution: AnalysisExecution) -> IssueSyncResult:
        if self.gitlab_client is None:
            logger.info("GitLab issue sync skipped: GitLab integration is not configured")
            return IssueSyncResult(created=0, reused=0, skipped=0)

        if execution.execution_type == "offline_reanalysis":
            new_findings = self.monitor_repository.new_findings_for_monitor_execution(execution)
            issueable_findings = self._issueable_findings(execution, new_findings)
            return self._sync_candidates(
                execution=execution,
                candidates=_group_findings_by_cve(issueable_findings),
                issue_source=ISSUE_SOURCE_MONITOR,
            )

        if execution.execution_type == "ci_pipeline":
            issueable_findings = self._issueable_findings(
                execution,
                self.sca_findings_loader(execution),
            )
            return self._sync_candidates(
                execution=execution,
                candidates=_group_findings_by_cve(issueable_findings),
                issue_source=ISSUE_SOURCE_SCA,
            )

        return IssueSyncResult(created=0, reused=0, skipped=0)

    def sync_for_offline_reanalysis(self, execution: AnalysisExecution) -> IssueSyncResult:
        if execution.execution_type != "offline_reanalysis":
            return IssueSyncResult(created=0, reused=0, skipped=0)
        return self.sync_for_execution(execution)

    def _sync_candidates(
        self,
        *,
        execution: AnalysisExecution,
        candidates: list[CveIssueCandidate],
        issue_source: str,
    ) -> IssueSyncResult:
        created = 0
        reused = 0
        skipped = 0
        start_date, due_date = _issue_dates(self.date_provider(), self.issue_due_days)
        existing_index = self._existing_issue_index()

        for candidate in candidates:
            try:
                labels = _issue_labels(self.labels, candidate, issue_source)
                existing_issue = self._find_existing_issue(candidate, existing_index)
                if existing_issue:
                    self._ensure_existing_issue_labels(existing_issue, labels)
                    reused += 1
                    continue

                self.gitlab_client.create_issue(
                    title=_issue_title(candidate),
                    description=_issue_description(execution, candidate, issue_source),
                    labels=labels,
                    start_date=start_date,
                    due_date=due_date,
                )
                created += 1
            except GitLabRequestError as exc:
                skipped += 1
                logger.warning("GitLab issue sync skipped %s: %s", candidate.cve, exc)

        return IssueSyncResult(created=created, reused=reused, skipped=skipped)

    def _load_sca_findings_for_execution(self, execution: AnalysisExecution) -> list[ScaFinding]:
        statement = (
            select(ScaFinding)
            .join(ToolRun, ToolRun.id == ScaFinding.tool_run_id)
            .options(
                joinedload(ScaFinding.tool_run),
                joinedload(ScaFinding.component),
                joinedload(ScaFinding.vulnerability),
            )
            .where(ToolRun.execution_id == execution.id)
        )
        return list(self.db.scalars(statement).unique().all())

    def _existing_issue_index(self) -> dict[str, GitLabIssue]:
        """Indexa por marcador las issues abiertas existentes en una sola pasada.

        Sustituye la búsqueda por fingerprint (una petición por marcador) por un
        único listado paginado, evitando el rate-limit de GitLab en lotes grandes.
        """
        if self.gitlab_client is None:
            return {}
        index: dict[str, GitLabIssue] = {}
        for issue in self.gitlab_client.list_open_issues(labels=self.labels):
            for marker in _MARKER_RE.findall(f"{issue.title}\n{issue.description}"):
                index.setdefault(marker.strip(), issue)
        return index

    def _find_existing_issue(
        self,
        candidate: CveIssueCandidate,
        index: dict[str, GitLabIssue],
    ) -> GitLabIssue | None:
        for fingerprint in candidate.fingerprints:
            issue = index.get(f"{FINGERPRINT_MARKER}{fingerprint}")
            if issue:
                return issue
        return index.get(f"{CVE_MARKER}{candidate.cve}")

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
            status = _normalized_status(triage.status if triage else finding.status)
            severity = _normalized_severity(finding.reported_severity)
            if severity in ISSUE_SEVERITIES and status in PENDING_TRIAGE_STATUSES:
                issueable_findings.append(finding)
        return issueable_findings

    def _ensure_existing_issue_labels(self, issue: GitLabIssue, labels: list[str]) -> None:
        if self.gitlab_client is None:
            return
        try:
            self.gitlab_client.ensure_issue_labels(issue, labels)
        except GitLabRequestError as exc:
            logger.warning("GitLab issue label repair skipped for issue #%s: %s", issue.iid, exc)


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


def _issue_description(
    execution: AnalysisExecution,
    candidate: CveIssueCandidate,
    issue_source: str,
) -> str:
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
            *_execution_context_lines(execution, issue_source),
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


def _issue_labels(base_labels: list[str], candidate: CveIssueCandidate, issue_source: str) -> list[str]:
    labels = [label for label in base_labels if label]
    severity_label = f"severity::{candidate.max_severity}"
    source_label = f"source::{issue_source}"
    return sorted(set([*labels, source_label, severity_label]))


def _issue_dates(start: date, due_days: int) -> tuple[str, str]:
    return start.isoformat(), (start + timedelta(days=due_days)).isoformat()


def _marker(prefix: str, value: str) -> str:
    return f"<!-- {prefix}{value.strip()} -->"


def _component_line(finding: ScaFinding) -> str:
    component = finding.component
    cpe = component.cpe.strip() if component and component.cpe else None
    cpe_suffix = f", CPE `{cpe}`" if cpe else ""
    return (
        f"- `{_component_key(finding)}` "
        f"fase `{finding.detection_phase}`, severidad `{_normalized_severity(finding.reported_severity)}`"
        f"{cpe_suffix}"
    )


def _build_label(build_number: int | None) -> str:
    return f"#{build_number}" if build_number is not None else "N/A"


def _execution_context_lines(execution: AnalysisExecution, issue_source: str) -> list[str]:
    if issue_source == ISSUE_SOURCE_MONITOR:
        return [
            f"- Build CI reevaluado: `{_build_label(execution.source_build_number)}`",
            f"- Build monitorizacion: `{_build_label(execution.build_number)}`",
        ]
    return [
        f"- Build CI: `{_build_label(execution.build_number)}`",
        f"- Pipeline: `{execution.pipeline_id or 'N/A'}`",
    ]


def _component_key(finding: ScaFinding) -> str:
    component = finding.component
    name = component.name if component else "unknown"
    version = component.version if component and component.version else "unknown"
    return f"{name.strip().lower()}@{version.strip().lower()}"


def _normalized_severity(value: str | None) -> str:
    return (value or "unknown").strip().lower()


def _normalized_status(value: str | None) -> str:
    return (value or "unknown").strip().lower()
