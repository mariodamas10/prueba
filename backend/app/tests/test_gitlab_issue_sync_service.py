from datetime import date
from types import SimpleNamespace
from uuid import uuid4

from app.integrations.gitlab import GitLabIssue
from app.services.gitlab_issue_sync_service import GitLabIssueSyncService


class _FakeGitLabClient:
    def __init__(self, issues: list[GitLabIssue] | None = None) -> None:
        self.issues = issues or []
        self.created: list[dict] = []
        self.list_calls = 0

    def list_open_issues(
        self,
        *,
        labels: list[str] | None = None,
        per_page: int = 100,
        max_pages: int = 20,
    ) -> list[GitLabIssue]:
        self.list_calls += 1
        if not labels:
            return list(self.issues)
        wanted = set(labels)
        return [issue for issue in self.issues if wanted.issubset(set(issue.labels))]

    def create_issue(
        self,
        *,
        title: str,
        description: str,
        labels: list[str],
        start_date: str | None = None,
        due_date: str | None = None,
    ) -> GitLabIssue:
        issue = GitLabIssue(
            iid=len(self.issues) + 1,
            title=title,
            description=description,
            labels=labels,
            start_date=start_date,
            due_date=due_date,
            web_url=f"https://gitlab.example/issues/{len(self.issues) + 1}",
        )
        self.created.append(
            {
                "title": title,
                "description": description,
                "labels": labels,
                "start_date": start_date,
                "due_date": due_date,
            }
        )
        self.issues.append(issue)
        return issue

    def ensure_issue_labels(self, issue: GitLabIssue, labels: list[str]) -> GitLabIssue:
        repaired = GitLabIssue(
            iid=issue.iid,
            title=issue.title,
            description=issue.description,
            labels=sorted(set(issue.labels) | set(labels)),
            start_date=issue.start_date,
            due_date=issue.due_date,
            web_url=issue.web_url,
        )
        self.issues = [repaired if item.iid == issue.iid else item for item in self.issues]
        return repaired


class _FakeMonitorRepository:
    def __init__(
        self,
        findings: list[SimpleNamespace],
        new_findings: list[SimpleNamespace] | None = None,
    ) -> None:
        self.findings = findings
        self.new_findings = findings if new_findings is None else new_findings

    def visible_findings_for_monitor_execution(self, execution: SimpleNamespace) -> list[SimpleNamespace]:
        return self.findings

    def new_findings_for_monitor_execution(self, execution: SimpleNamespace) -> list[SimpleNamespace]:
        return self.new_findings


class _FakeTriageRepository:
    def get_by_fingerprints(
        self,
        *,
        project_id,
        finding_type: str,
        fingerprints: list[str],
    ) -> dict[str, SimpleNamespace]:
        return {}


def test_gitlab_issue_sync_creates_one_issue_per_cve() -> None:
    client = _FakeGitLabClient()
    service = _service(
        client,
        [
            _finding("CVE-2026-0001", "openssl", "3.0.0", "fp-a", "critical"),
            _finding("CVE-2026-0001", "libssl", "3.0.0", "fp-b", "high"),
        ],
    )

    execution = _execution()
    result = service.sync_for_offline_reanalysis(execution)

    assert result.created == 1
    assert result.reused == 0
    created = client.created[0]
    assert created["title"] == "[DevSecOps][CVE] CVE-2026-0001 en 2 componentes"
    assert "severity::critical" in created["labels"]
    assert "source::cve-monitor" in created["labels"]
    assert created["start_date"] == "2026-06-03"
    assert created["due_date"] == "2026-06-10"
    assert f"Ejecución offline: `{execution.id}`" not in created["description"]
    assert "- Build CI reevaluado: `#17`" in created["description"]
    assert "- Build monitorizacion: `#42`" in created["description"]
    assert "CPE `cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*`" in created["description"]
    assert "<!-- devsecops:cve=CVE-2026-0001 -->" in created["description"]
    assert "<!-- devsecops:fingerprint=fp-a -->" in created["description"]
    assert "<!-- devsecops:fingerprint=fp-b -->" in created["description"]


def test_gitlab_issue_sync_reuses_existing_issue_by_fingerprint_first() -> None:
    client = _FakeGitLabClient([
        GitLabIssue(
            iid=7,
            title="Existing issue",
            description="<!-- devsecops:fingerprint=fp-a -->",
            labels=["devsecops"],
        )
    ])
    service = _service(client, [_finding("CVE-2026-0001", "openssl", "3.0.0", "fp-a")])

    result = service.sync_for_offline_reanalysis(_execution())

    assert result.created == 0
    assert result.reused == 1
    assert client.list_calls == 1


def test_gitlab_issue_sync_repairs_labels_when_reusing_existing_issue() -> None:
    client = _FakeGitLabClient([
        GitLabIssue(
            iid=7,
            title="Existing issue",
            description="<!-- devsecops:fingerprint=fp-a -->",
            labels=["devsecops"],
        )
    ])
    service = _service(client, [_finding("CVE-2026-0001", "openssl", "3.0.0", "fp-a")])

    result = service.sync_for_offline_reanalysis(_execution())

    assert result.created == 0
    assert result.reused == 1
    assert set(client.issues[0].labels) == {"devsecops", "severity::high", "source::cve-monitor"}


def test_gitlab_issue_sync_reuses_existing_issue_by_cve_after_fingerprint_miss() -> None:
    client = _FakeGitLabClient([
        GitLabIssue(
            iid=8,
            title="Existing issue",
            description="<!-- devsecops:cve=CVE-2026-0001 -->",
            labels=["devsecops"],
        )
    ])
    service = _service(client, [_finding("CVE-2026-0001", "openssl", "3.0.0", "fp-new")])

    result = service.sync_for_offline_reanalysis(_execution())

    assert result.created == 0
    assert result.reused == 1
    assert client.list_calls == 1


def test_gitlab_issue_sync_creates_issue_when_only_component_matches() -> None:
    client = _FakeGitLabClient([
        GitLabIssue(
            iid=9,
            title="Existing issue",
            description="openssl@3.0.0",
        )
    ])
    service = _service(client, [_finding("CVE-2026-0001", "openssl", "3.0.0", "fp-new")])

    result = service.sync_for_offline_reanalysis(_execution())

    assert result.created == 1
    assert result.reused == 0
    assert client.list_calls == 1


def test_gitlab_issue_sync_only_creates_critical_and_high_pending_issues() -> None:
    client = _FakeGitLabClient()
    service = _service(
        client,
        [
            _finding("CVE-2026-0001", "openssl", "3.0.0", "fp-a", "Critical"),
            _finding("CVE-2026-0002", "zlib", "1.2.13", "fp-b", "HIGH"),
            _finding("CVE-2026-0003", "sqlite", "3.39.1", "fp-c", "MEDIUM"),
            _finding("CVE-2026-0004", "curl", "8.0.0", "fp-d", "critical", status="Fixed"),
        ],
    )

    result = service.sync_for_offline_reanalysis(_execution())

    assert result.created == 2
    assert result.reused == 0
    assert [item["title"] for item in client.created] == [
        "[DevSecOps][CVE] CVE-2026-0001 en openssl@3.0.0",
        "[DevSecOps][CVE] CVE-2026-0002 en zlib@1.2.13",
    ]


def test_gitlab_issue_sync_monitoring_only_uses_new_findings() -> None:
    client = _FakeGitLabClient()
    existing_in_source_ci = _finding("CVE-2026-0001", "openssl", "3.0.0", "fp-a", "critical")
    new_in_reanalysis = _finding("CVE-2026-0002", "zlib", "1.2.13", "fp-b", "high")
    service = _service(
        client,
        [existing_in_source_ci, new_in_reanalysis],
        new_findings=[new_in_reanalysis],
    )

    result = service.sync_for_offline_reanalysis(_execution())

    assert result.created == 1
    assert client.created[0]["title"] == "[DevSecOps][CVE] CVE-2026-0002 en zlib@1.2.13"


def test_gitlab_issue_sync_creates_sca_issues_for_ci_pipeline() -> None:
    client = _FakeGitLabClient()
    service = _service(
        client,
        [
            _finding("CVE-2026-0001", "openssl", "3.0.0", "fp-a", "critical"),
            _finding("CVE-2026-0002", "zlib", "1.2.13", "fp-b", "high"),
            _finding("CVE-2026-0003", "sqlite", "3.39.1", "fp-c", "medium"),
        ],
    )

    result = service.sync_for_execution(_execution(execution_type="ci_pipeline"))

    assert result.created == 2
    assert result.reused == 0
    created = client.created[0]
    assert "source::sca" in created["labels"]
    assert created["start_date"] == "2026-06-03"
    assert created["due_date"] == "2026-06-10"
    assert "- Build CI: `#42`" in created["description"]
    assert "- Build monitorizacion:" not in created["description"]


def test_gitlab_issue_sync_skips_unsupported_execution_type() -> None:
    client = _FakeGitLabClient()
    service = _service(client, [_finding("CVE-2026-0001", "openssl", "3.0.0", "fp-a")])

    result = service.sync_for_execution(_execution(execution_type="manual_audit"))

    assert result.created == 0
    assert result.reused == 0
    assert client.created == []


def _service(
    client: _FakeGitLabClient,
    findings: list[SimpleNamespace],
    *,
    new_findings: list[SimpleNamespace] | None = None,
) -> GitLabIssueSyncService:
    return GitLabIssueSyncService(
        db=object(),
        gitlab_client=client,
        labels=["devsecops"],
        issue_due_days=7,
        date_provider=lambda: date(2026, 6, 3),
        monitor_repository=_FakeMonitorRepository(findings, new_findings),
        triage_repository=_FakeTriageRepository(),
        sca_findings_loader=lambda _execution: findings,
    )


def _execution(execution_type: str = "offline_reanalysis") -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(),
        project_id=uuid4(),
        execution_type=execution_type,
        build_number=42,
        source_build_number=17,
        pipeline_id="devsecops-ci",
    )


def _finding(
    cve: str,
    component_name: str,
    component_version: str,
    fingerprint: str,
    severity: str = "high",
    cpe: str | None = None,
    status: str = "new",
) -> SimpleNamespace:
    return SimpleNamespace(
        fingerprint=fingerprint,
        reported_severity=severity,
        detection_phase="sbom",
        status=status,
        component=SimpleNamespace(
            name=component_name,
            version=component_version,
            cpe=cpe or f"cpe:2.3:a:{component_name}:{component_name}:{component_version}:*:*:*:*:*:*:*",
        ),
        vulnerability=SimpleNamespace(
            vulnerability_id=cve,
            data_source_url=f"https://nvd.nist.gov/vuln/detail/{cve}",
            reference_urls=[],
        ),
    )
