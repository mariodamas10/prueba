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

    def get_for_context(
        self,
        *,
        project_id: UUID,
        fingerprint: str,
        context_sha256: str,
        model_name: str,
        prompt_version: str,
    ) -> AiTriageAssessment | None:
        statement = (
            select(AiTriageAssessment)
            .where(
                AiTriageAssessment.project_id == project_id,
                AiTriageAssessment.fingerprint == fingerprint,
                AiTriageAssessment.context_sha256 == context_sha256,
                AiTriageAssessment.model_name == model_name,
                AiTriageAssessment.prompt_version == prompt_version,
            )
            .limit(1)
        )
        return self.db.scalars(statement).one_or_none()

    def get_latest_for_context(
        self,
        *,
        project_id: UUID,
        fingerprint: str,
        context_sha256: str,
    ) -> AiTriageAssessment | None:
        statement = (
            select(AiTriageAssessment)
            .where(
                AiTriageAssessment.project_id == project_id,
                AiTriageAssessment.fingerprint == fingerprint,
                AiTriageAssessment.context_sha256 == context_sha256,
            )
            .order_by(AiTriageAssessment.created_at.desc())
            .limit(1)
        )
        return self.db.scalars(statement).one_or_none()

    def create_for_context(
        self,
        *,
        project_id: UUID,
        fingerprint: str,
        finding_id: UUID,
        vulnerability_bundle_id: UUID | None,
        model_name: str,
        prompt_version: str,
        context_sha256: str,
        context_snapshot: dict,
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
            vulnerability_bundle_id=vulnerability_bundle_id,
            model_name=model_name,
            prompt_version=prompt_version,
            context_sha256=context_sha256,
            context_snapshot=context_snapshot,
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
            existing = self.get_for_context(
                project_id=project_id,
                fingerprint=fingerprint,
                context_sha256=context_sha256,
                model_name=model_name,
                prompt_version=prompt_version,
            )
            if existing is None:
                raise
            return existing
        self.db.refresh(item)
        return item
