"""Composición de routers de la API v1."""

from fastapi import APIRouter

from app.api.v1.endpoints import (
    components,
    cve_monitor,
    executions,
    fuzzing,
    hardening,
    health,
    notifications,
    overview,
    pipeline,
    projects,
    reports,
    sast,
    sca,
    secrets,
    security_control_assessments,
    security_controls,
)


api_router = APIRouter()
api_router.include_router(health.router, tags=["health"])
api_router.include_router(projects.router, tags=["projects"])
api_router.include_router(cve_monitor.router, tags=["cve-monitor"])
api_router.include_router(notifications.router, tags=["notifications"])
api_router.include_router(executions.router, tags=["executions"])
api_router.include_router(overview.router, tags=["overview"])
api_router.include_router(pipeline.router, tags=["pipeline"])
api_router.include_router(sast.router, tags=["sast"])
api_router.include_router(sca.router, tags=["sca"])
api_router.include_router(reports.router, tags=["reports"])
api_router.include_router(secrets.router, tags=["secrets"])
api_router.include_router(components.router, tags=["components"])
api_router.include_router(hardening.router, tags=["hardening"])
api_router.include_router(fuzzing.router, tags=["fuzzing"])
api_router.include_router(security_controls.router, tags=["security-controls"])
api_router.include_router(security_control_assessments.router, tags=["security-controls"])
