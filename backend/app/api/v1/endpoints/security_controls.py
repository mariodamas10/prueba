"""Endpoints de auditoría de controles de seguridad y exportación PDF."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.repositories.execution_repository import ExecutionRepository
from app.repositories.security_control_repository import SecurityControlRepository
from app.reports.security_control_audit_report import (
    build_security_control_audit_report_filename,
    build_security_control_audit_report_pdf,
)
from app.schemas.security_controls import (
    SecurityControlAuditExportRequest,
    SecurityControlAuditRead,
)


router = APIRouter(prefix="/executions")


@router.get("/{execution_id}/security-controls/audit", response_model=SecurityControlAuditRead)
def get_security_control_audit(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> SecurityControlAuditRead:
    return SecurityControlAuditRead.model_validate(
        SecurityControlRepository(db).get_audit(execution_id)
    )


@router.post("/{execution_id}/security-controls/audit/report.pdf", response_class=Response)
def download_security_control_audit_report(
    execution_id: UUID,
    payload: SecurityControlAuditExportRequest,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    try:
        pdf = build_security_control_audit_report_pdf(db, execution_id, payload)
        execution = ExecutionRepository(db).get_execution_detail(execution_id)
        filename = build_security_control_audit_report_filename(execution)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={
            "Access-Control-Expose-Headers": "Content-Disposition",
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )

