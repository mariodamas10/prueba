import re
from dataclasses import dataclass

from app.core.config import Settings
from app.integrations.jenkins import JenkinsBuildStatus, JenkinsClient, JenkinsQueuedBuild
from app.pipelines.catalog import get_pipeline_job, list_pipeline_jobs, normalize_parameters


QUEUE_ID_PATTERN = re.compile(r"/queue/item/(?P<queue_id>\d+)/?")
DASHBOARD_TRIGGER_TYPE_PARAMETER = "TRIGGER_TYPE"
DASHBOARD_TRIGGER_TYPE_VALUE = "manual"


class PipelineConfigurationError(Exception):
    """No existe configuración local para el job solicitado."""


class PipelineValidationError(Exception):
    """El payload de lanzamiento no coincide con el contrato del pipeline."""


@dataclass(frozen=True)
class PipelineJobStatusSnapshot:
    job_key: str
    jenkins_job_name: str | None
    configured: bool
    status: JenkinsBuildStatus


class PipelineRunService:
    def __init__(self, settings: Settings, jenkins_client: JenkinsClient) -> None:
        self.settings = settings
        self.jenkins_client = jenkins_client

    def trigger(self, job_key: str, parameters: dict[str, bool | str]) -> tuple[str, JenkinsQueuedBuild]:
        job = get_pipeline_job(job_key)
        if job is None:
            raise PipelineValidationError(f"Unknown pipeline job: {job_key}")

        jenkins_job_name = self.settings.jenkins_job_map.get(job.settings_job_key)
        if not jenkins_job_name:
            raise PipelineConfigurationError(f"Jenkins job is not configured for key: {job_key}")

        try:
            normalized_parameters = normalize_parameters(job, parameters)
        except ValueError as exc:
            raise PipelineValidationError(str(exc)) from exc

        normalized_parameters[DASHBOARD_TRIGGER_TYPE_PARAMETER] = DASHBOARD_TRIGGER_TYPE_VALUE
        queued_build = self.jenkins_client.trigger_job(jenkins_job_name, normalized_parameters)
        return jenkins_job_name, queued_build

    def get_queue_status(self, queue_id: int) -> JenkinsBuildStatus:
        return self.jenkins_client.get_queue_status(queue_id)

    def get_build_status(self, job_key: str, build_number: int) -> JenkinsBuildStatus:
        job = get_pipeline_job(job_key)
        if job is None:
            raise PipelineValidationError(f"Unknown pipeline job: {job_key}")

        jenkins_job_name = self.settings.jenkins_job_map.get(job.settings_job_key)
        if not jenkins_job_name:
            raise PipelineConfigurationError(f"Jenkins job is not configured for key: {job_key}")

        return self.jenkins_client.get_build_status(jenkins_job_name, build_number)

    def list_job_statuses(self) -> list[PipelineJobStatusSnapshot]:
        snapshots: list[PipelineJobStatusSnapshot] = []
        for job in list_pipeline_jobs(self.settings):
            if not job.jenkins_job_name:
                snapshots.append(
                    PipelineJobStatusSnapshot(
                        job_key=job.key,
                        jenkins_job_name=None,
                        configured=False,
                        status=_unknown_job_status("Jenkins no está configurado para este job."),
                    )
                )
                continue

            snapshots.append(
                PipelineJobStatusSnapshot(
                    job_key=job.key,
                    jenkins_job_name=job.jenkins_job_name,
                    configured=job.configured,
                    status=self.jenkins_client.get_latest_build_status(job.jenkins_job_name),
                )
            )
        return snapshots


def extract_queue_id(queue_url: str | None) -> int | None:
    if not queue_url:
        return None
    match = QUEUE_ID_PATTERN.search(queue_url)
    if not match:
        return None
    return int(match.group("queue_id"))


def _unknown_job_status(message: str) -> JenkinsBuildStatus:
    return JenkinsBuildStatus(
        state="unknown",
        result=None,
        build_number=None,
        build_url=None,
        duration_seconds=None,
        queue_url=None,
        message=message,
    )
