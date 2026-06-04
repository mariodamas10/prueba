from fastapi.testclient import TestClient

from app.api.v1.endpoints.pipeline import get_pipeline_run_service
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.integrations.jenkins import JenkinsBuildStatus, JenkinsQueuedBuild
from app.main import app
from app.pipelines.service import PipelineJobStatusSnapshot, PipelineRunService


def _settings() -> Settings:
    return Settings(
        jenkins_base_url="http://localhost:8080",
        jenkins_username="jenkins-user",
        jenkins_api_token="jenkins-token",
        jenkins_job_general="mosquitto-devsecops-local",
        jenkins_job_monitoring="mosquitto-vulnerability-monitoring",
    )


def test_pipeline_jobs_expose_configured_jenkins_names() -> None:
    app.dependency_overrides[get_settings] = _settings
    try:
        client = TestClient(app)
        response = client.get("/api/v1/pipeline/jobs")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    jobs = {job["key"]: job for job in response.json()["jobs"]}
    assert jobs["general"]["jenkins_job_name"] == "mosquitto-devsecops-local"
    assert jobs["general"]["configured"] is True
    assert jobs["general"]["status_poll_interval_seconds"] == 1800
    assert jobs["monitoring"]["jenkins_job_name"] == "mosquitto-vulnerability-monitoring"
    assert jobs["monitoring"]["status_poll_interval_seconds"] == 60
    assert "RUN_COVERITY_CERT" in {parameter["name"] for parameter in jobs["general"]["parameters"]}
    assert "RUN_COVERITY_MISRA" in {parameter["name"] for parameter in jobs["general"]["parameters"]}


class _FakePipelineRunService:
    def trigger(self, job_key: str, parameters: dict[str, bool | str]) -> tuple[str, JenkinsQueuedBuild]:
        assert job_key == "general"
        assert parameters == {"RUN_COVERITY_MISRA": True}
        return "mosquitto-devsecops-local", JenkinsQueuedBuild(
            queue_url="http://localhost:8080/queue/item/42/",
            status_code=201,
        )

    def get_queue_status(self, queue_id: int) -> JenkinsBuildStatus:
        assert queue_id == 42
        return JenkinsBuildStatus(
            state="finished",
            result="SUCCESS",
            build_number=7,
            build_url="http://localhost:8080/job/mosquitto-devsecops-local/7/",
            duration_seconds=42.5,
            queue_url="http://localhost:8080/queue/item/42/",
            message="El job ha finalizado.",
        )

    def get_build_status(self, job_key: str, build_number: int) -> JenkinsBuildStatus:
        assert job_key == "general"
        assert build_number == 7
        return JenkinsBuildStatus(
            state="finished",
            result="SUCCESS",
            build_number=7,
            build_url="http://localhost:8080/job/mosquitto-devsecops-local/7/",
            duration_seconds=42.5,
            queue_url=None,
            message="El job ha finalizado.",
        )

    def list_job_statuses(self) -> list[PipelineJobStatusSnapshot]:
        return [
            PipelineJobStatusSnapshot(
                job_key="general",
                jenkins_job_name="mosquitto-devsecops-local",
                configured=True,
                status=JenkinsBuildStatus(
                    state="finished",
                    result="SUCCESS",
                    build_number=7,
                    build_url="http://localhost:8080/job/mosquitto-devsecops-local/7/",
                    duration_seconds=42.5,
                    queue_url=None,
                    message="El job ha finalizado.",
                ),
            ),
            PipelineJobStatusSnapshot(
                job_key="monitoring",
                jenkins_job_name="mosquitto-vulnerability-monitoring",
                configured=True,
                status=JenkinsBuildStatus(
                    state="running",
                    result=None,
                    build_number=3,
                    build_url="http://localhost:8080/job/mosquitto-vulnerability-monitoring/3/",
                    duration_seconds=None,
                    queue_url=None,
                    message="El job está en ejecución.",
                ),
            ),
        ]


def test_pipeline_run_endpoint_queues_job() -> None:
    app.dependency_overrides[get_pipeline_run_service] = lambda: _FakePipelineRunService()
    try:
        client = TestClient(app)
        response = client.post(
            "/api/v1/pipeline/runs",
            json={"job_key": "general", "parameters": {"RUN_COVERITY_MISRA": True}},
        )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 202
    assert response.json() == {
        "job_key": "general",
        "jenkins_job_name": "mosquitto-devsecops-local",
        "queue_id": 42,
        "queue_url": "http://localhost:8080/queue/item/42/",
        "status_code": 201,
        "message": "Job enviado a Jenkins",
    }


class _CapturingJenkinsClient:
    def __init__(self) -> None:
        self.job_name: str | None = None
        self.parameters: dict[str, bool | str] | None = None

    def trigger_job(self, job_name: str, parameters: dict[str, bool | str]) -> JenkinsQueuedBuild:
        self.job_name = job_name
        self.parameters = parameters
        return JenkinsQueuedBuild(
            queue_url="http://localhost:8080/queue/item/84/",
            status_code=201,
        )


def test_pipeline_run_service_marks_dashboard_triggers_as_manual() -> None:
    jenkins_client = _CapturingJenkinsClient()
    service = PipelineRunService(settings=_settings(), jenkins_client=jenkins_client)  # type: ignore[arg-type]

    service.trigger("general", {"RUN_COVERITY_MISRA": True})

    assert jenkins_client.job_name == "mosquitto-devsecops-local"
    assert jenkins_client.parameters is not None
    assert jenkins_client.parameters["RUN_COVERITY_MISRA"] is True
    assert jenkins_client.parameters["TRIGGER_TYPE"] == "manual"


class _FakeDbSession:
    def get(self, *_args, **_kwargs):
        return None


def test_jenkins_completed_event_endpoint_publishes_pipeline_notification() -> None:
    app.dependency_overrides[get_db] = lambda: _FakeDbSession()
    app.dependency_overrides[get_settings] = _settings
    try:
        client = TestClient(app)
        response = client.post(
            "/api/v1/pipeline/events/jenkins-completed",
            json={
                "job_key": "general",
                "jenkins_job_name": "mosquitto-devsecops-local",
                "build_number": 12,
                "build_url": "http://localhost:8080/job/mosquitto-devsecops-local/12/",
                "result": "SUCCESS",
                "trigger_type": "jenkins",
            },
        )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    assert response.json()[0] == {
        "id": "pipeline:mosquitto-devsecops-local:12:SUCCESS",
        "source": "pipeline",
        "kind": "pipeline_finished",
        "tone": "ok",
        "title": "Job de Jenkins finalizado",
        "message": "mosquitto-devsecops-local #12: SUCCESS",
        "created_at": response.json()[0]["created_at"],
        "project_id": None,
        "execution_id": None,
        "trigger_type": "jenkins",
        "severity": None,
        "route": None,
        "url": "http://localhost:8080/job/mosquitto-devsecops-local/12/",
        "counts": {},
        "cves": [],
        "payload": {
            "job_key": "general",
            "jenkins_job_name": "mosquitto-devsecops-local",
            "build_number": 12,
            "result": "SUCCESS",
            "duration_seconds": None,
        },
    }


def test_jenkins_completed_event_endpoint_accepts_configured_bearer_token() -> None:
    def settings_with_webhook_token() -> Settings:
        return Settings(
            jenkins_base_url="http://localhost:8080",
            jenkins_username="jenkins-user",
            jenkins_api_token="jenkins-token",
            jenkins_webhook_token="secret-token",
            jenkins_job_general="mosquitto-devsecops-local",
            jenkins_job_monitoring="mosquitto-vulnerability-monitoring",
        )

    app.dependency_overrides[get_db] = lambda: _FakeDbSession()
    app.dependency_overrides[get_settings] = settings_with_webhook_token
    try:
        client = TestClient(app)
        response = client.post(
            "/api/v1/pipeline/events/jenkins-completed",
            headers={"Authorization": "Bearer secret-token"},
            json={
                "job_key": "general",
                "jenkins_job_name": "mosquitto-devsecops-local",
                "build_number": 12,
                "result": "SUCCESS",
            },
        )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    assert response.json()[0]["id"] == "pipeline:mosquitto-devsecops-local:12:SUCCESS"


def test_jenkins_completed_event_endpoint_trims_bearer_token_whitespace() -> None:
    def settings_with_webhook_token() -> Settings:
        return Settings(
            jenkins_base_url="http://localhost:8080",
            jenkins_username="jenkins-user",
            jenkins_api_token="jenkins-token",
            jenkins_webhook_token=" secret-token \n",
            jenkins_job_general="mosquitto-devsecops-local",
            jenkins_job_monitoring="mosquitto-vulnerability-monitoring",
        )

    app.dependency_overrides[get_db] = lambda: _FakeDbSession()
    app.dependency_overrides[get_settings] = settings_with_webhook_token
    try:
        client = TestClient(app)
        response = client.post(
            "/api/v1/pipeline/events/jenkins-completed",
            headers={"Authorization": "Bearer secret-token "},
            json={
                "job_key": "general",
                "jenkins_job_name": "mosquitto-devsecops-local",
                "build_number": 12,
                "result": "SUCCESS",
            },
        )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200


def test_jenkins_completed_event_endpoint_rejects_invalid_bearer_token() -> None:
    def settings_with_webhook_token() -> Settings:
        return Settings(
            jenkins_base_url="http://localhost:8080",
            jenkins_username="jenkins-user",
            jenkins_api_token="jenkins-token",
            jenkins_webhook_token="secret-token",
            jenkins_job_general="mosquitto-devsecops-local",
            jenkins_job_monitoring="mosquitto-vulnerability-monitoring",
        )

    app.dependency_overrides[get_db] = lambda: _FakeDbSession()
    app.dependency_overrides[get_settings] = settings_with_webhook_token
    try:
        client = TestClient(app)
        response = client.post(
            "/api/v1/pipeline/events/jenkins-completed",
            headers={"Authorization": "Bearer wrong-token"},
            json={
                "job_key": "general",
                "jenkins_job_name": "mosquitto-devsecops-local",
                "build_number": 12,
                "result": "SUCCESS",
            },
        )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid Jenkins webhook token."


def test_pipeline_job_statuses_endpoint_returns_latest_jenkins_builds() -> None:
    app.dependency_overrides[get_pipeline_run_service] = lambda: _FakePipelineRunService()
    try:
        client = TestClient(app)
        response = client.get("/api/v1/pipeline/jobs/status")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    assert response.json() == {
        "jobs": [
            {
                "job_key": "general",
                "jenkins_job_name": "mosquitto-devsecops-local",
                "configured": True,
                "state": "finished",
                "result": "SUCCESS",
                "build_number": 7,
                "build_url": "http://localhost:8080/job/mosquitto-devsecops-local/7/",
                "duration_seconds": 42.5,
                "message": "El job ha finalizado.",
            },
            {
                "job_key": "monitoring",
                "jenkins_job_name": "mosquitto-vulnerability-monitoring",
                "configured": True,
                "state": "running",
                "result": None,
                "build_number": 3,
                "build_url": "http://localhost:8080/job/mosquitto-vulnerability-monitoring/3/",
                "duration_seconds": None,
                "message": "El job está en ejecución.",
            },
        ]
    }


def test_pipeline_queue_status_endpoint_returns_normalized_status() -> None:
    app.dependency_overrides[get_pipeline_run_service] = lambda: _FakePipelineRunService()
    try:
        client = TestClient(app)
        response = client.get("/api/v1/pipeline/runs/queue/42/status")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    assert response.json() == {
        "state": "finished",
        "result": "SUCCESS",
        "build_number": 7,
        "build_url": "http://localhost:8080/job/mosquitto-devsecops-local/7/",
        "duration_seconds": 42.5,
        "queue_id": 42,
        "queue_url": "http://localhost:8080/queue/item/42/",
        "message": "El job ha finalizado.",
    }


def test_pipeline_build_status_endpoint_returns_normalized_status() -> None:
    app.dependency_overrides[get_pipeline_run_service] = lambda: _FakePipelineRunService()
    try:
        client = TestClient(app)
        response = client.get("/api/v1/pipeline/runs/general/builds/7/status")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    assert response.json() == {
        "state": "finished",
        "result": "SUCCESS",
        "build_number": 7,
        "build_url": "http://localhost:8080/job/mosquitto-devsecops-local/7/",
        "duration_seconds": 42.5,
        "queue_id": None,
        "queue_url": None,
        "message": "El job ha finalizado.",
    }
