"""Endpoints para consultar y lanzar jobs Jenkins de DevSecOps."""

from secrets import compare_digest
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.integrations.jenkins import JenkinsClient, JenkinsConfigurationError, JenkinsRequestError
from app.pipelines.catalog import list_pipeline_jobs
from app.pipelines.service import (
    PipelineConfigurationError,
    PipelineRunService,
    PipelineValidationError,
    extract_queue_id,
)
from app.schemas.pipeline import (
    PipelineJobStatusesRead,
    PipelineJobStatusRead,
    PipelineJobsRead,
    PipelineRunCreate,
    PipelineRunQueued,
    PipelineRunStatusRead,
)
from app.schemas.notifications import JenkinsCompletedEventCreate, NotificationEventRead
from app.services.notification_service import NotificationService, sync_gitlab_issues_for_execution


router = APIRouter(prefix="/pipeline")


def get_jenkins_client(settings: Annotated[Settings, Depends(get_settings)]) -> JenkinsClient:
    return JenkinsClient(
        base_url=settings.jenkins_base_url,
        username=settings.jenkins_username,
        api_token=settings.jenkins_api_token_value,
        timeout_seconds=settings.jenkins_request_timeout_seconds,
    )


def get_pipeline_run_service(
    settings: Annotated[Settings, Depends(get_settings)],
    jenkins_client: Annotated[JenkinsClient, Depends(get_jenkins_client)],
) -> PipelineRunService:
    return PipelineRunService(settings=settings, jenkins_client=jenkins_client)


def verify_jenkins_webhook_token(
    settings: Annotated[Settings, Depends(get_settings)],
    authorization: Annotated[str | None, Header()] = None,
) -> None:
    expected_token = settings.jenkins_webhook_token_value
    if not expected_token:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Jenkins webhook authentication is not configured.",
        )

    prefix = "Bearer "
    if not authorization or not authorization.startswith(prefix):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Jenkins webhook token.",
        )

    received_token = authorization.removeprefix(prefix).strip()
    if not compare_digest(received_token, expected_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Jenkins webhook token.",
        )


@router.get("/jobs", response_model=PipelineJobsRead)
def list_jobs(settings: Annotated[Settings, Depends(get_settings)]) -> PipelineJobsRead:
    return PipelineJobsRead(jobs=list_pipeline_jobs(settings))


@router.get("/jobs/status", response_model=PipelineJobStatusesRead)
def list_job_statuses(
    service: Annotated[PipelineRunService, Depends(get_pipeline_run_service)],
) -> PipelineJobStatusesRead:
    try:
        snapshots = service.list_job_statuses()
    except (PipelineConfigurationError, JenkinsConfigurationError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except JenkinsRequestError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return PipelineJobStatusesRead(
        jobs=[
            PipelineJobStatusRead(
                job_key=snapshot.job_key,
                jenkins_job_name=snapshot.jenkins_job_name,
                configured=snapshot.configured,
                state=snapshot.status.state,
                result=snapshot.status.result,
                build_number=snapshot.status.build_number,
                build_url=snapshot.status.build_url,
                duration_seconds=snapshot.status.duration_seconds,
                message=snapshot.status.message,
            )
            for snapshot in snapshots
        ]
    )


@router.post("/runs", response_model=PipelineRunQueued, status_code=202)
def trigger_run(
    payload: PipelineRunCreate,
    service: Annotated[PipelineRunService, Depends(get_pipeline_run_service)],
) -> PipelineRunQueued:
    try:
        jenkins_job_name, queued_build = service.trigger(payload.job_key, payload.parameters)
    except PipelineValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (PipelineConfigurationError, JenkinsConfigurationError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except JenkinsRequestError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return PipelineRunQueued(
        job_key=payload.job_key,
        jenkins_job_name=jenkins_job_name,
        queue_id=extract_queue_id(queued_build.queue_url),
        queue_url=queued_build.queue_url,
        status_code=queued_build.status_code,
        message="Job enviado a Jenkins",
    )


@router.get("/runs/queue/{queue_id}/status", response_model=PipelineRunStatusRead)
def get_queue_status(
    queue_id: int,
    service: Annotated[PipelineRunService, Depends(get_pipeline_run_service)],
) -> PipelineRunStatusRead:
    try:
        status = service.get_queue_status(queue_id)
    except (PipelineConfigurationError, JenkinsConfigurationError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except JenkinsRequestError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return PipelineRunStatusRead(
        state=status.state,
        result=status.result,
        build_number=status.build_number,
        build_url=status.build_url,
        duration_seconds=status.duration_seconds,
        queue_id=queue_id,
        queue_url=status.queue_url,
        message=status.message,
    )


@router.get("/runs/{job_key}/builds/{build_number}/status", response_model=PipelineRunStatusRead)
def get_build_status(
    job_key: str,
    build_number: int,
    service: Annotated[PipelineRunService, Depends(get_pipeline_run_service)],
) -> PipelineRunStatusRead:
    try:
        status = service.get_build_status(job_key, build_number)
    except PipelineValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (PipelineConfigurationError, JenkinsConfigurationError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except JenkinsRequestError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return PipelineRunStatusRead(
        state=status.state,
        result=status.result,
        build_number=status.build_number,
        build_url=status.build_url,
        duration_seconds=status.duration_seconds,
        queue_id=None,
        queue_url=status.queue_url,
        message=status.message,
    )


@router.post("/events/jenkins-completed", response_model=list[NotificationEventRead])
async def publish_jenkins_completed_event(
    payload: JenkinsCompletedEventCreate,
    background_tasks: BackgroundTasks,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    _: Annotated[None, Depends(verify_jenkins_webhook_token)],
) -> list[NotificationEventRead]:
    events = await NotificationService(db, settings=settings).publish_jenkins_completed(payload)
    if payload.execution_id is not None:
        background_tasks.add_task(
            sync_gitlab_issues_for_execution,
            payload.execution_id,
            project_id=payload.project_id,
            settings=settings,
        )
    return events
