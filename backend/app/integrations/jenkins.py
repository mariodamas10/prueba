import base64
import json
from dataclasses import dataclass
from socket import timeout as SocketTimeout
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen


class JenkinsConfigurationError(Exception):
    """La integración con Jenkins no tiene la configuración mínima necesaria."""


class JenkinsRequestError(Exception):
    """Jenkins rechazó o no pudo procesar una petición."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        self.status_code = status_code
        super().__init__(message)


@dataclass(frozen=True)
class JenkinsQueuedBuild:
    queue_url: str | None
    status_code: int


@dataclass(frozen=True)
class JenkinsBuildStatus:
    state: str
    result: str | None
    build_number: int | None
    build_url: str | None
    duration_seconds: float | None
    queue_url: str | None
    message: str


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
        """Lanza un build parametrizado y devuelve la ubicación del item de cola."""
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
        except (TimeoutError, SocketTimeout) as exc:
            raise JenkinsRequestError("Jenkins request timed out") from exc

    def get_queue_status(self, queue_id: int) -> JenkinsBuildStatus:
        """Consulta un item de cola y, si ya tiene build, el estado del build."""
        self._ensure_configured()
        queue_url = f"{self.base_url}/queue/item/{queue_id}/"
        queue_item = self._get_json(f"{queue_url}api/json")

        if bool(queue_item.get("cancelled")):
            return JenkinsBuildStatus(
                state="canceled",
                result="CANCELED",
                build_number=None,
                build_url=None,
                duration_seconds=None,
                queue_url=queue_url,
                message="El item de cola fue cancelado.",
            )

        executable = queue_item.get("executable")
        if not isinstance(executable, dict):
            why = queue_item.get("why")
            return JenkinsBuildStatus(
                state="queued",
                result=None,
                build_number=None,
                build_url=None,
                duration_seconds=None,
                queue_url=queue_url,
                message=str(why) if why else "El job sigue en cola.",
            )

        build_url = executable.get("url")
        build_number = executable.get("number")
        if not isinstance(build_url, str):
            return JenkinsBuildStatus(
                state="unknown",
                result=None,
                build_number=build_number if isinstance(build_number, int) else None,
                build_url=None,
                duration_seconds=None,
                queue_url=queue_url,
                message="Jenkins no informó URL de build.",
            )

        build = self._get_json(f"{build_url.rstrip('/')}/api/json")
        return _build_status_from_json(build, build_url=build_url, queue_url=queue_url)

    def get_build_status(self, job_name: str, build_number: int) -> JenkinsBuildStatus:
        """Consulta directamente un build de Jenkins ya materializado."""
        self._ensure_configured()
        build_url = f"{self.base_url}/{_job_path(job_name)}/{build_number}/"
        build = self._get_json(f"{build_url}api/json")
        return _build_status_from_json(build, build_url=build_url, queue_url=None)

    def get_latest_build_status(self, job_name: str) -> JenkinsBuildStatus:
        """Consulta el último build conocido de un job de Jenkins."""
        self._ensure_configured()
        last_build_url = f"{self.base_url}/{_job_path(job_name)}/lastBuild/"
        try:
            build = self._get_json(f"{last_build_url}api/json")
        except JenkinsRequestError as exc:
            if exc.status_code == 404:
                return JenkinsBuildStatus(
                    state="unknown",
                    result=None,
                    build_number=None,
                    build_url=None,
                    duration_seconds=None,
                    queue_url=None,
                    message="Jenkins no tiene builds para este job.",
                )
            raise

        build_url = build.get("url")
        return _build_status_from_json(
            build,
            build_url=build_url if isinstance(build_url, str) else last_build_url,
            queue_url=None,
        )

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
        except (TimeoutError, SocketTimeout) as exc:
            raise JenkinsRequestError("Jenkins request timed out") from exc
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

    def _get_json(self, url: str) -> dict[str, object]:
        request = Request(
            url,
            headers={**self._base_headers(), "Accept": "application/json"},
            method="GET",
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            raise JenkinsRequestError(f"Jenkins returned HTTP {exc.code}", exc.code) from exc
        except URLError as exc:
            raise JenkinsRequestError(f"Jenkins is not reachable: {exc.reason}") from exc
        except (TimeoutError, SocketTimeout) as exc:
            raise JenkinsRequestError("Jenkins request timed out") from exc
        except json.JSONDecodeError as exc:
            raise JenkinsRequestError("Jenkins JSON response is invalid") from exc

        if not isinstance(payload, dict):
            raise JenkinsRequestError("Jenkins JSON response is not an object")
        return payload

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


def _build_status_from_json(
    build: dict[str, object],
    *,
    build_url: str,
    queue_url: str | None,
) -> JenkinsBuildStatus:
    building = bool(build.get("building"))
    result = build.get("result")
    number = build.get("number")
    duration = build.get("duration")
    return JenkinsBuildStatus(
        state="running" if building else "finished",
        result=result if isinstance(result, str) else None,
        build_number=number if isinstance(number, int) else None,
        build_url=build_url,
        duration_seconds=(duration / 1000) if not building and isinstance(duration, (int, float)) else None,
        queue_url=queue_url,
        message="El job está en ejecución." if building else "El job ha finalizado.",
    )
