from app.core.config import Settings
from app.integrations.jenkins import JenkinsClient, JenkinsQueuedBuild
from app.pipelines.catalog import get_pipeline_job, normalize_parameters


class PipelineConfigurationError(Exception):
    """No existe configuracion local para el job solicitado."""


class PipelineValidationError(Exception):
    """El payload de lanzamiento no coincide con el contrato del pipeline."""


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

        queued_build = self.jenkins_client.trigger_job(jenkins_job_name, normalized_parameters)
        return jenkins_job_name, queued_build
