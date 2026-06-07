from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen


logger = logging.getLogger(__name__)


class GitLabConfigurationError(RuntimeError):
    pass


class GitLabRequestError(RuntimeError):
    """Error de transporte/autorización de la API de GitLab.

    Conserva el ``status_code`` HTTP para que las capas superiores puedan
    traducir el fallo a un mensaje accionable (401 token, 403 permisos, 404
    recurso) sin volver a inspeccionar la excepción de red original.
    """

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class GitLabIssue:
    iid: int
    title: str
    description: str
    labels: list[str] = field(default_factory=list)
    start_date: str | None = None
    due_date: str | None = None
    web_url: str | None = None


class GitLabClient:
    def __init__(
        self,
        *,
        base_url: str,
        project_id: str,
        access_token: str,
        timeout_seconds: float = 15.0,
        max_retries: int = 5,
        retry_backoff_seconds: float = 1.0,
    ) -> None:
        if not base_url.strip():
            raise GitLabConfigurationError("GITLAB_BASE_URL is required")
        if not project_id.strip():
            raise GitLabConfigurationError("GITLAB_PROJECT_ID is required")
        if not access_token.strip():
            raise GitLabConfigurationError("A GitLab access token is required")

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

    def list_open_issues(
        self,
        *,
        labels: list[str] | None = None,
        per_page: int = 100,
        max_pages: int = 20,
    ) -> list[GitLabIssue]:
        """Lista issues abiertas (paginado) filtradas por etiqueta.

        Una única recuperación masiva sustituye a una búsqueda por marcador, lo
        que reduce drásticamente el número de peticiones y evita el rate-limit
        (HTTP 429) durante la sincronización de un lote grande de hallazgos.
        """
        collected: list[GitLabIssue] = []
        for page in range(1, max_pages + 1):
            query: dict[str, object] = {"state": "opened", "per_page": per_page, "page": page}
            if labels:
                query["labels"] = ",".join(labels)
            payload = self._request("GET", f"/issues?{urlencode(query)}")
            if not isinstance(payload, list) or not payload:
                break
            collected.extend(_issue_from_payload(item) for item in payload if isinstance(item, dict))
            if len(payload) < per_page:
                break
        return collected

    def get_repository_file_text(self, *, file_path: str, ref: str) -> str:
        if not file_path.strip():
            raise GitLabRequestError("GitLab repository file path is required")
        if not ref.strip():
            raise GitLabRequestError("GitLab repository ref is required")

        encoded_path = quote(file_path.strip(), safe="")
        params = urlencode({"ref": ref.strip()})
        return self._request_text("GET", f"/repository/files/{encoded_path}/raw?{params}")

    def create_issue(
        self,
        *,
        title: str,
        description: str,
        labels: list[str],
        start_date: str | None = None,
        due_date: str | None = None,
    ) -> GitLabIssue:
        issue_payload = {
            "title": title,
            "description": description,
            "labels": ",".join(labels),
        }
        if start_date:
            issue_payload["start_date"] = start_date
        if due_date:
            issue_payload["due_date"] = due_date

        payload = self._request("POST", "/issues", issue_payload)
        if not isinstance(payload, dict):
            raise GitLabRequestError("GitLab issue creation returned an unexpected payload")
        issue = _issue_from_payload(payload)
        return self.ensure_issue_labels(issue, labels)

    def ensure_issue_labels(self, issue: GitLabIssue, labels: list[str]) -> GitLabIssue:
        requested_labels = _normalized_labels(labels)
        if not requested_labels or set(requested_labels).issubset(set(issue.labels)):
            return issue

        merged_labels = sorted(set(issue.labels) | set(requested_labels))
        payload = self._request(
            "PUT",
            f"/issues/{issue.iid}",
            {"labels": ",".join(merged_labels)},
        )
        if not isinstance(payload, dict):
            raise GitLabRequestError("GitLab issue label update returned an unexpected payload")
        return _issue_from_payload(payload)

    def _request(self, method: str, path: str, payload: dict | None = None):
        body = self._request_text(method, path, payload)
        try:
            return json.loads(body) if body else None
        except json.JSONDecodeError as exc:
            raise GitLabRequestError("GitLab API returned invalid JSON") from exc

    def _request_text(self, method: str, path: str, payload: dict | None = None) -> str:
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
                raise GitLabRequestError(
                    f"GitLab API returned HTTP {exc.code}{_error_detail(exc)}",
                    status_code=exc.code,
                ) from exc
            except URLError as exc:
                raise GitLabRequestError(f"GitLab API request failed: {exc.reason}") from exc

        return body


def _issue_from_payload(payload: dict) -> GitLabIssue:
    return GitLabIssue(
        iid=int(payload.get("iid") or 0),
        title=str(payload.get("title") or ""),
        description=str(payload.get("description") or ""),
        labels=_labels_from_payload(payload.get("labels")),
        start_date=payload.get("start_date"),
        due_date=payload.get("due_date"),
        web_url=payload.get("web_url"),
    )


def _labels_from_payload(value) -> list[str]:
    if isinstance(value, list):
        return _normalized_labels(str(label) for label in value)
    if isinstance(value, str):
        return _normalized_labels(value.split(","))
    return []


def _normalized_labels(labels) -> list[str]:
    return sorted({str(label).strip() for label in labels if str(label).strip()})


def _error_detail(exc: HTTPError) -> str:
    """Extrae el mensaje del cuerpo de error de GitLab para diagnósticos claros.

    GitLab responde con ``{"message": ...}`` o ``{"error": ...}``; capturarlo
    distingue, por ejemplo, un 403 por scope insuficiente de un 403 por rol.
    """
    try:
        raw = exc.read().decode("utf-8", errors="replace").strip()
    except Exception:  # pragma: no cover - lectura defensiva del stream de error
        return ""
    if not raw:
        return ""
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return f": {raw[:200]}"
    message = payload.get("message") or payload.get("error") or payload.get("error_description")
    if isinstance(message, (dict, list)):
        message = json.dumps(message, ensure_ascii=False)
    return f": {message}" if message else ""


def _retry_delay(exc: HTTPError, base_delay: float, attempt: int) -> float:
    retry_after = exc.headers.get("Retry-After")
    if retry_after:
        try:
            # GitLab indica explícitamente cuándo reintentar; respetarlo (hasta un
            # máximo prudente) es lo que de verdad evita agotar reintentos en 429.
            return min(float(retry_after), 60.0)
        except ValueError:
            pass
    return min(base_delay * (2 ** attempt), 10.0)
