from uuid import UUID

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session, joinedload
from sqlalchemy.sql import Select

from app.core.errors import EntityNotFoundError
from app.db.models import (
    FINDING_STATUSES,
    AnalysisExecution,
    FindingTriage,
    ProductComponent,
    ScaFinding,
    ToolRun,
    Vulnerability,
)
from app.repositories.finding_triage_repository import (
    FINDING_TYPE_SCA,
    FindingTriageRepository,
)


class ScaRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_findings(
        self,
        execution_id: UUID,
        page: int,
        page_size: int,
        severity: str | None = None,
        component: str | None = None,
        vulnerability_id: str | None = None,
        detection_phase: str | None = None,
        product_impact: bool | None = None,
        included_in_product_build: bool | None = None,
        included_in_runtime_artifact: bool | None = None,
        status: str | None = None,
    ) -> tuple[list[dict], int]:
        execution = self.db.get(AnalysisExecution, execution_id)
        if execution is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        id_statement = self._build_id_statement(
            execution_id=execution_id,
            severity=severity,
            component=component,
            vulnerability_id=vulnerability_id,
            detection_phase=detection_phase,
            product_impact=product_impact,
            included_in_product_build=included_in_product_build,
            included_in_runtime_artifact=included_in_runtime_artifact,
            status=status,
        )
        total = int(
            self.db.scalar(select(func.count()).select_from(id_statement.order_by(None).subquery())) or 0
        )
        paged_ids = list(
            self.db.scalars(id_statement.offset((page - 1) * page_size).limit(page_size)).all()
        )
        if not paged_ids:
            return [], total

        findings_statement = (
            select(ScaFinding)
            .options(
                joinedload(ScaFinding.tool_run),
                joinedload(ScaFinding.component),
                joinedload(ScaFinding.vulnerability),
            )
            .where(ScaFinding.id.in_(paged_ids))
        )
        findings_by_id = {
            finding.id: finding for finding in self.db.scalars(findings_statement).unique().all()
        }
        triage_by_fingerprint = FindingTriageRepository(self.db).get_by_fingerprints(
            project_id=execution.project_id,
            finding_type=FINDING_TYPE_SCA,
            fingerprints=[
                findings_by_id[finding_id].fingerprint
                for finding_id in paged_ids
                if findings_by_id[finding_id].fingerprint is not None
            ],
        )
        return [
            self._to_item(
                findings_by_id[finding_id],
                triage_by_fingerprint.get(findings_by_id[finding_id].fingerprint or ""),
            )
            for finding_id in paged_ids
        ], total

    def list_all_findings(self, execution_id: UUID) -> list[dict]:
        execution = self.db.get(AnalysisExecution, execution_id)
        if execution is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        finding_ids = list(self.db.scalars(self._build_id_statement(execution_id=execution_id)).all())
        if not finding_ids:
            return []

        findings_statement = (
            select(ScaFinding)
            .options(
                joinedload(ScaFinding.tool_run),
                joinedload(ScaFinding.component),
                joinedload(ScaFinding.vulnerability),
            )
            .where(ScaFinding.id.in_(finding_ids))
        )
        findings_by_id = {
            finding.id: finding for finding in self.db.scalars(findings_statement).unique().all()
        }
        triage_by_fingerprint = FindingTriageRepository(self.db).get_by_fingerprints(
            project_id=execution.project_id,
            finding_type=FINDING_TYPE_SCA,
            fingerprints=[
                findings_by_id[finding_id].fingerprint
                for finding_id in finding_ids
                if findings_by_id[finding_id].fingerprint is not None
            ],
        )
        return [
            self._to_item(
                findings_by_id[finding_id],
                triage_by_fingerprint.get(findings_by_id[finding_id].fingerprint or ""),
            )
            for finding_id in finding_ids
        ]

    def update_triage(
        self,
        finding_id: UUID,
        status: str,
        comment: str | None = None,
        reviewed_by: str | None = None,
    ) -> dict:
        if status not in FINDING_STATUSES:
            raise ValueError(f"status must be one of {', '.join(FINDING_STATUSES)}")

        finding = self._get_finding_with_execution(finding_id)
        if finding.fingerprint is None:
            raise ValueError("finding has no fingerprint")

        project_id = finding.tool_run.execution.project_id
        triage = FindingTriageRepository(self.db).upsert(
            project_id=project_id,
            finding_type=FINDING_TYPE_SCA,
            fingerprint=finding.fingerprint,
            status=status,
            comment=comment,
            reviewed_by=reviewed_by,
        )
        self.db.commit()
        self.db.refresh(triage)
        return self._to_item(finding, triage)

    def get_finding(self, finding_id: UUID) -> dict:
        finding = self._get_finding_with_execution(finding_id)
        triage = None
        if finding.fingerprint is not None:
            triage = FindingTriageRepository(self.db).get_by_fingerprints(
                project_id=finding.tool_run.execution.project_id,
                finding_type=FINDING_TYPE_SCA,
                fingerprints=[finding.fingerprint],
            ).get(finding.fingerprint)
        return self._to_item(finding, triage)

    def finding_history(self, finding_id: UUID) -> list[dict]:
        finding = self._get_finding_with_execution(finding_id)
        if finding.fingerprint is None:
            return []

        project_id = finding.tool_run.execution.project_id
        triage = FindingTriageRepository(self.db).get_by_fingerprints(
            project_id=project_id,
            finding_type=FINDING_TYPE_SCA,
            fingerprints=[finding.fingerprint],
        ).get(finding.fingerprint)
        statement = (
            select(ScaFinding)
            .join(ToolRun, ToolRun.id == ScaFinding.tool_run_id)
            .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
            .options(
                joinedload(ScaFinding.tool_run).joinedload(ToolRun.execution),
                joinedload(ScaFinding.component),
                joinedload(ScaFinding.vulnerability),
            )
            .where(
                AnalysisExecution.project_id == project_id,
                ScaFinding.fingerprint == finding.fingerprint,
            )
            .order_by(AnalysisExecution.started_at.desc(), ScaFinding.id.desc())
        )
        items = self.db.scalars(statement).unique().all()
        deduped_items = self._dedupe_history_items(items)
        return [self._to_history_item(item, triage) for item in deduped_items]

    @staticmethod
    def _dedupe_history_items(items: list[ScaFinding]) -> list[ScaFinding]:
        seen: dict[UUID, ScaFinding] = {}
        order: list[UUID] = []
        for item in items:
            execution_id = item.tool_run.execution_id
            if execution_id not in seen:
                seen[execution_id] = item
                order.append(execution_id)
        return [seen[execution_id] for execution_id in order]

    @staticmethod
    def _build_id_statement(
        execution_id: UUID,
        severity: str | None = None,
        component: str | None = None,
        vulnerability_id: str | None = None,
        detection_phase: str | None = None,
        product_impact: bool | None = None,
        included_in_product_build: bool | None = None,
        included_in_runtime_artifact: bool | None = None,
        status: str | None = None,
    ) -> Select:
        triage_status = func.coalesce(FindingTriage.status, ScaFinding.status)
        filters = [ToolRun.execution_id == execution_id]
        if severity:
            filters.append(ScaFinding.reported_severity == severity)
        if component:
            filters.append(ProductComponent.name.ilike(f"%{component}%"))
        if vulnerability_id:
            filters.append(Vulnerability.vulnerability_id.ilike(f"%{vulnerability_id}%"))
        if detection_phase:
            filters.append(ScaFinding.detection_phase == detection_phase)
        if product_impact is not None:
            filters.append(ScaFinding.product_impact == product_impact)
        if included_in_product_build is not None:
            filters.append(ProductComponent.included_in_product_build == included_in_product_build)
        if included_in_runtime_artifact is not None:
            filters.append(
                ProductComponent.included_in_runtime_artifact == included_in_runtime_artifact
            )
        if status:
            filters.append(triage_status == status)

        return (
            select(ScaFinding.id)
            .join(ToolRun, ToolRun.id == ScaFinding.tool_run_id)
            .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
            .join(ProductComponent, ProductComponent.id == ScaFinding.product_component_id)
            .join(Vulnerability, Vulnerability.id == ScaFinding.vulnerability_id)
            .outerjoin(FindingTriage, ScaRepository._triage_join_condition())
            .where(*filters)
            .order_by(ScaFinding.reported_severity, Vulnerability.vulnerability_id, ScaFinding.id)
        )

    @staticmethod
    def _triage_join_condition():
        return and_(
            FindingTriage.project_id == AnalysisExecution.project_id,
            FindingTriage.finding_type == FINDING_TYPE_SCA,
            FindingTriage.fingerprint == ScaFinding.fingerprint,
        )

    def _get_finding_with_execution(self, finding_id: UUID) -> ScaFinding:
        statement = (
            select(ScaFinding)
            .options(
                joinedload(ScaFinding.tool_run).joinedload(ToolRun.execution),
                joinedload(ScaFinding.component),
                joinedload(ScaFinding.vulnerability),
            )
            .where(ScaFinding.id == finding_id)
        )
        finding = self.db.scalars(statement).unique().one_or_none()
        if finding is None:
            raise EntityNotFoundError("sca_finding", str(finding_id))
        return finding

    @staticmethod
    def _to_item(finding: ScaFinding, triage: FindingTriage | None = None) -> dict:
        component = finding.component
        vulnerability = finding.vulnerability
        return {
            "id": finding.id,
            "tool_name": finding.tool_run.tool_name,
            "component": {
                "id": component.id,
                "name": component.name,
                "version": component.version,
                "purl": component.purl,
                "cpe": component.cpe,
                "component_role": component.component_role,
                "included_in_product_build": component.included_in_product_build,
                "included_in_runtime_artifact": component.included_in_runtime_artifact,
                "confidence": component.confidence,
                "review_status": component.review_status,
            },
            "vulnerability": {
                "id": vulnerability.id,
                "vulnerability_id": vulnerability.vulnerability_id,
                "source": vulnerability.source,
                "base_severity": vulnerability.base_severity,
                "cvss_score": vulnerability.cvss_score,
                "cvss_vector": vulnerability.cvss_vector,
                "epss_score": vulnerability.epss_score,
                "epss_percentile": vulnerability.epss_percentile,
                "cwe_ids": vulnerability.cwe_ids,
                "description": vulnerability.description,
                "data_source_url": vulnerability.data_source_url,
                "reference_urls": vulnerability.reference_urls,
                "risk_score": vulnerability.risk_score,
            },
            "source_evidence_id": finding.source_evidence_id,
            "reported_severity": finding.reported_severity,
            "detection_phase": finding.detection_phase,
            "product_impact": finding.product_impact,
            "match_type": finding.match_type,
            "fix_available": finding.fix_available,
            "fix_versions": finding.fix_versions,
            "status": triage.status if triage else finding.status,
            "triage_comment": triage.comment if triage else None,
            "reviewed_by": triage.reviewed_by if triage else None,
            "reviewed_at": triage.reviewed_at if triage else None,
            "scanner_evidence": finding.scanner_evidence,
            "fingerprint": finding.fingerprint,
            "fingerprint_algorithm": finding.fingerprint_algorithm,
        }

    @staticmethod
    def _to_history_item(finding: ScaFinding, triage: FindingTriage | None = None) -> dict:
        execution = finding.tool_run.execution
        return {
            "finding_id": finding.id,
            "execution_id": execution.id,
            "execution_type": execution.execution_type,
            "build_number": execution.build_number,
            "branch": execution.branch,
            "commit_sha": execution.commit_sha,
            "started_at": execution.started_at,
            "status": triage.status if triage else finding.status,
            "component_name": finding.component.name,
            "component_version": finding.component.version,
            "vulnerability_id": finding.vulnerability.vulnerability_id,
        }
