from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.db.models import FindingTriage

DEFAULT_TRIAGE_STATUS = "new"
FINDING_TYPE_SAST = "sast"
FINDING_TYPE_SCA = "sca"
FINDING_TYPE_SECRET = "secret"


class FindingTriageRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_fingerprints(
        self,
        project_id: UUID,
        finding_type: str,
        fingerprints: list[str],
    ) -> dict[str, FindingTriage]:
        if not fingerprints:
            return {}
        statement = select(FindingTriage).where(
            FindingTriage.project_id == project_id,
            FindingTriage.finding_type == finding_type,
            FindingTriage.fingerprint.in_(set(fingerprints)),
        )
        return {triage.fingerprint: triage for triage in self.db.scalars(statement).all()}

    def upsert(
        self,
        project_id: UUID,
        finding_type: str,
        fingerprint: str,
        status: str,
        comment: str | None = None,
        reviewed_by: str | None = None,
    ) -> FindingTriage:
        now = datetime.now(timezone.utc)
        statement = (
            insert(FindingTriage)
            .values(
                project_id=project_id,
                finding_type=finding_type,
                fingerprint=fingerprint,
                status=status,
                comment=comment,
                reviewed_by=reviewed_by,
                reviewed_at=now,
                created_at=now,
                updated_at=now,
            )
            .on_conflict_do_update(
                constraint="uq_finding_triage_identity",
                set_={
                    "status": status,
                    "comment": comment,
                    "reviewed_by": reviewed_by,
                    "reviewed_at": now,
                    "updated_at": now,
                },
            )
            .returning(FindingTriage.id)
        )
        triage_id = self.db.scalar(statement)
        triage = self.db.get(FindingTriage, triage_id)
        if triage is None:
            raise RuntimeError("finding_triage upsert did not return a persisted row")
        return triage
