from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AiTriageAssessment
from app.schemas.ai import AiTriageContent


class AiTriageRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def latest_for_sca_finding(self, finding_id: UUID) -> AiTriageAssessment | None:
        statement = (
            select(AiTriageAssessment)
            .where(
                AiTriageAssessment.finding_type == "sca",
                AiTriageAssessment.sca_finding_id == finding_id,
            )
            .order_by(AiTriageAssessment.created_at.desc(), AiTriageAssessment.id.desc())
            .limit(1)
        )
        return self.db.scalars(statement).one_or_none()

    def create_for_sca_finding(
        self,
        *,
        finding_id: UUID,
        model_name: str,
        prompt_version: str,
        context_sha256: str,
        assessment: AiTriageContent,
        input_tokens: int | None,
        output_tokens: int | None,
        total_duration_ms: int | None,
    ) -> AiTriageAssessment:
        item = AiTriageAssessment(
            id=uuid4(),
            finding_type="sca",
            sca_finding_id=finding_id,
            model_name=model_name,
            prompt_version=prompt_version,
            context_sha256=context_sha256,
            assessment=assessment.model_dump(),
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_duration_ms=total_duration_ms,
            created_at=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        self.db.add(item)
        self.db.commit()
        self.db.refresh(item)
        return item
