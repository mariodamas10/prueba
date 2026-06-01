import base64
import json
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen


class JenkinsConfigurationError(Exception):
    """La integracion Jenkins no tiene la configuracion minima necesaria."""


class JenkinsRequestError(Exception):
    """Jenkins rechazo o no pudo procesar una peticion."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        self.status_code = status_code
        super().__init__(message)


@dataclass(frozen=True)
class JenkinsQueuedBuild:
    queue_url: str | None
    status_code: int


class JenkinsClient:
    def __init__(
        self,
        base_url: str | None,
        username: str | None,
        api_token: str | None,
        timeout_seconds: float,
    ) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.username = username or ""
        self.api_token = api_token or ""
        self.timeout_seconds = timeout_seconds

    def trigger_job(self, job_name: str, parameters: dict[str, bool | str]) -> JenkinsQueuedBuild:
        """Lanza un build parametrizado y devuelve la ubicacion del item de cola."""
        self._ensure_configured()
        headers = self._base_headers()
        headers.update(self._crumb_header())

        payload = urlencode(_jenkins_parameters(parameters)).encode("utf-8")
        request = Request(
            f"{self.base_url}/{_job_path(job_name)}/buildWithParameters",
            data=payload,
            headers={
                **headers,
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                return JenkinsQueuedBuild(
                    queue_url=response.headers.get("Location"),
                    status_code=response.status,
                )
        except HTTPError as exc:
            raise JenkinsRequestError(
                f"Jenkins returned HTTP {exc.code} while triggering {job_name}",
                exc.code,
            ) from exc
        except URLError as exc:
            raise JenkinsRequestError(f"Jenkins is not reachable: {exc.reason}") from exc

    def _crumb_header(self) -> dict[str, str]:
        request = Request(
            f"{self.base_url}/crumbIssuer/api/json",
            headers={**self._base_headers(), "Accept": "application/json"},
            method="GET",
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                data = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            if exc.code == 404:
                return {}
            raise JenkinsRequestError(f"Jenkins crumb issuer returned HTTP {exc.code}", exc.code) from exc
        except URLError as exc:
            raise JenkinsRequestError(f"Jenkins is not reachable: {exc.reason}") from exc
        except (json.JSONDecodeError, KeyError) as exc:
            raise JenkinsRequestError("Jenkins crumb response is invalid") from exc

        crumb_request_field = data.get("crumbRequestField")
        crumb = data.get("crumb")
        if not isinstance(crumb_request_field, str) or not isinstance(crumb, str):
            raise JenkinsRequestError("Jenkins crumb response is incomplete")
        return {crumb_request_field: crumb}

    def _base_headers(self) -> dict[str, str]:
        token = base64.b64encode(f"{self.username}:{self.api_token}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {token}"}

    def _ensure_configured(self) -> None:
        missing = [
            name
            for name, value in (
                ("JENKINS_BASE_URL", self.base_url),
                ("JENKINS_USERNAME", self.username),
                ("JENKINS_API_TOKEN", self.api_token),
            )
            if not value
        ]
        if missing:
            raise JenkinsConfigurationError(f"Missing Jenkins settings: {', '.join(missing)}")


def _job_path(job_name: str) -> str:
    parts = [part for part in job_name.split("/") if part]
    if not parts:
        raise JenkinsConfigurationError("Jenkins job name is empty")
    return "/".join(f"job/{quote(part, safe='')}" for part in parts)


def _jenkins_parameters(parameters: dict[str, bool | str]) -> dict[str, str]:
    return {
        name: "true" if value is True else "false" if value is False else value
        for name, value in parameters.items()
    }
