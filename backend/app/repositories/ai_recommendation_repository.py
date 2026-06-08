from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AiRecommendation
from app.schemas.ai import AiMitigationContent


class AiRecommendationRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def latest_for_location(
        self,
        *,
        finding_id: UUID,
        location_id: UUID,
    ) -> AiRecommendation | None:
        statement = (
            select(AiRecommendation)
            .where(
                AiRecommendation.finding_id == finding_id,
                AiRecommendation.location_id == location_id,
            )
            .order_by(AiRecommendation.created_at.desc(), AiRecommendation.id.desc())
            .limit(1)
        )
        return self.db.scalars(statement).one_or_none()

    def create(
        self,
        *,
        finding_id: UUID,
        location_id: UUID,
        model_name: str,
        prompt_version: str,
        source_sha256: str,
        commit_sha: str | None,
        recommendation: AiMitigationContent,
        input_tokens: int | None,
        output_tokens: int | None,
        total_duration_ms: int | None,
    ) -> AiRecommendation:
        item = AiRecommendation(
            id=uuid4(),
            finding_id=finding_id,
            location_id=location_id,
            model_name=model_name,
            prompt_version=prompt_version,
            source_sha256=source_sha256,
            commit_sha=commit_sha,
            recommendation=recommendation.model_dump(),
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_duration_ms=total_duration_ms,
            created_at=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        self.db.add(item)
        self.db.commit()
        self.db.refresh(item)
        return item
