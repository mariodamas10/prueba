from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import AiTriageAssessment
from app.schemas.ai import AiTriageContent


class AiTriageRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_for_identity(
        self,
        *,
        project_id: UUID,
        fingerprint: str,
    ) -> AiTriageAssessment | None:
        statement = (
            select(AiTriageAssessment)
            .where(
                AiTriageAssessment.project_id == project_id,
                AiTriageAssessment.fingerprint == fingerprint,
            )
            .limit(1)
        )
        return self.db.scalars(statement).one_or_none()

    def create_for_identity(
        self,
        *,
        project_id: UUID,
        fingerprint: str,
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
            project_id=project_id,
            fingerprint=fingerprint,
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
        try:
            self.db.commit()
        except IntegrityError:
            self.db.rollback()
            existing = self.get_for_identity(
                project_id=project_id,
                fingerprint=fingerprint,
            )
            if existing is None:
                raise
            return existing
        self.db.refresh(item)
        return item
