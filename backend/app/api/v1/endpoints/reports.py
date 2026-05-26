from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.reports.sca_report import build_sca_report_pdf


router = APIRouter(prefix="/executions")


@router.get("/{execution_id}/reports/sca.pdf", response_class=Response)
def download_sca_report(
    execution_id: UUID,
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    try:
        pdf = build_sca_report_pdf(db, execution_id)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="sca-report-{execution_id}.pdf"',
        },
    )
