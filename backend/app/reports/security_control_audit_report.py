from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.repositories.execution_repository import ExecutionRepository
from app.repositories.security_control_repository import SecurityControlRepository
from app.schemas.security_controls import SecurityControlAuditExportRequest
from app.reports.common import (
    build_hierarchical_toc,
    build_report_filename,
    build_report_reference,
    render_pdf,
    render_template,
)


SECURITY_CONTROL_AUDIT_TEMPLATE = "security_control_audit_report.html.j2"


def build_security_control_audit_report_pdf(
    db: Session,
    execution_id: UUID,
    request: SecurityControlAuditExportRequest,
) -> bytes:
    context = build_security_control_audit_report_context(db, execution_id, request)
    html = render_template(SECURITY_CONTROL_AUDIT_TEMPLATE, context)
    return render_pdf(html)


def build_security_control_audit_report_context(
    db: Session,
    execution_id: UUID,
    request: SecurityControlAuditExportRequest,
) -> dict[str, Any]:
    execution = ExecutionRepository(db).get_execution_detail(execution_id)
    audit = SecurityControlRepository(db).get_audit(execution_id, request.assessments)
    generated_at = datetime.now(UTC)
    return {
        "report": {
            "title": "Auditoria de controles de seguridad",
            "subtitle": "Evaluacion SSDLC / DevSecOps para software embebido C/C++",
            "classification": "Confidencial",
            "reference": build_report_reference(execution, "AUDIT"),
            "generated_at": generated_at,
            "generated_by": request.generated_by,
        },
        "execution": execution,
        "audit": audit,
        "toc": build_toc(audit),
    }


def build_security_control_audit_report_filename(
    execution: dict[str, Any],
    generated_at: datetime | None = None,
) -> str:
    return build_report_filename(execution, "AUDITORIA_CONTROLES", generated_at)


def build_toc(audit: dict[str, Any]) -> list[dict[str, str]]:
    sections: list[dict[str, Any]] = [
        {"href": "#summary", "label": "Resumen ejecutivo", "level": 1},
        {"href": "#frameworks", "label": "Cumplimiento por framework", "level": 1},
    ]
    sections.extend(
        {
            "href": f"#category-{category['id']}",
            "label": category["title"],
            "level": 2,
        }
        for category in audit["categories"]
    )
    return build_hierarchical_toc(sections)
