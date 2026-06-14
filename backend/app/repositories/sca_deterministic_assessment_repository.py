from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import ScaDeterministicAssessment
from app.schemas.sca_assessment import ScaDeterministicEvaluation


class ScaDeterministicAssessmentRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_for_context(
        self,
        *,
        project_id: UUID,
        fingerprint: str,
        vulnerability_bundle_id: UUID | None,
        context_sha256: str,
        rule_version: str,
    ) -> ScaDeterministicAssessment | None:
        statement = (
            select(ScaDeterministicAssessment)
            .where(
                ScaDeterministicAssessment.project_id == project_id,
                ScaDeterministicAssessment.fingerprint == fingerprint,
                ScaDeterministicAssessment.vulnerability_bundle_id
                == vulnerability_bundle_id,
                ScaDeterministicAssessment.context_sha256 == context_sha256,
                ScaDeterministicAssessment.rule_version == rule_version,
            )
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
        context_sha256: str,
        rule_version: str,
        context_snapshot: dict,
        evaluation: ScaDeterministicEvaluation,
    ) -> ScaDeterministicAssessment:
        item = ScaDeterministicAssessment(
            id=uuid4(),
            project_id=project_id,
            fingerprint=fingerprint,
            sca_finding_id=finding_id,
            vulnerability_bundle_id=vulnerability_bundle_id,
            rule_version=rule_version,
            context_sha256=context_sha256,
            context_snapshot=context_snapshot,
            evaluation=evaluation.model_dump(),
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
                vulnerability_bundle_id=vulnerability_bundle_id,
                context_sha256=context_sha256,
                rule_version=rule_version,
            )
            if existing is None:
                raise
            return existing
        self.db.refresh(item)
        return item
