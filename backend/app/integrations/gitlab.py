from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen


logger = logging.getLogger(__name__)


class GitLabConfigurationError(RuntimeError):
    pass


class GitLabRequestError(RuntimeError):
    pass


@dataclass(frozen=True)
class GitLabIssue:
    iid: int
    title: str
    description: str
    web_url: str | None = None


class GitLabClient:
    def __init__(
        self,
        *,
        base_url: str,
        project_id: str,
        access_token: str,
        timeout_seconds: float = 15.0,
        max_retries: int = 3,
        retry_backoff_seconds: float = 1.0,
    ) -> None:
        if not base_url.strip():
            raise GitLabConfigurationError("GITLAB_BASE_URL is required")
        if not project_id.strip():
            raise GitLabConfigurationError("GITLAB_PROJECT_ID is required")
        if not access_token.strip():
            raise GitLabConfigurationError("GITLAB_ACCESS_TOKEN is required")

        self.base_url = base_url.rstrip("/")
        self.project_id = project_id.strip()
        self.access_token = access_token.strip()
        self.timeout_seconds = timeout_seconds
        self.max_retries = max(0, max_retries)
        self.retry_backoff_seconds = max(0.1, retry_backoff_seconds)

    def search_open_issues(self, query: str, *, limit: int = 20) -> list[GitLabIssue]:
        params = urlencode({"state": "opened", "search": query, "per_page": limit})
        payload = self._request("GET", f"/issues?{params}")
        if not isinstance(payload, list):
            raise GitLabRequestError("GitLab issue search returned an unexpected payload")
        return [_issue_from_payload(item) for item in payload if isinstance(item, dict)]

    def create_issue(
        self,
        *,
        title: str,
        description: str,
        labels: list[str],
    ) -> GitLabIssue:
        payload = self._request(
            "POST",
            "/issues",
            {
                "title": title,
                "description": description,
                "labels": ",".join(labels),
            },
        )
        if not isinstance(payload, dict):
            raise GitLabRequestError("GitLab issue creation returned an unexpected payload")
        return _issue_from_payload(payload)

    def _request(self, method: str, path: str, payload: dict | None = None):
        project = quote(self.project_id, safe="")
        url = f"{self.base_url}/api/v4/projects/{project}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Accept": "application/json",
            "PRIVATE-TOKEN": self.access_token,
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"

        request = Request(url, data=data, headers=headers, method=method)
        for attempt in range(self.max_retries + 1):
            try:
                with urlopen(request, timeout=self.timeout_seconds) as response:
                    body = response.read().decode("utf-8")
                break
            except HTTPError as exc:
                if exc.code == 429 and attempt < self.max_retries:
                    time.sleep(_retry_delay(exc, self.retry_backoff_seconds, attempt))
                    continue
                raise GitLabRequestError(f"GitLab API returned HTTP {exc.code}") from exc
            except URLError as exc:
                raise GitLabRequestError(f"GitLab API request failed: {exc.reason}") from exc

        try:
            return json.loads(body) if body else None
        except json.JSONDecodeError as exc:
            raise GitLabRequestError("GitLab API returned invalid JSON") from exc


def _issue_from_payload(payload: dict) -> GitLabIssue:
    return GitLabIssue(
        iid=int(payload.get("iid") or 0),
        title=str(payload.get("title") or ""),
        description=str(payload.get("description") or ""),
        web_url=payload.get("web_url"),
    )


def _retry_delay(exc: HTTPError, base_delay: float, attempt: int) -> float:
    retry_after = exc.headers.get("Retry-After")
    if retry_after:
        try:
            return min(float(retry_after), 10.0)
        except ValueError:
            pass
    return min(base_delay * (2 ** attempt), 10.0)
