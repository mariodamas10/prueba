from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload
from sqlalchemy.sql import Select

from app.core.errors import EntityNotFoundError
from app.db.models import AnalysisExecution, ProductComponent, ScaFinding, ToolRun, Vulnerability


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
        if self.db.get(AnalysisExecution, execution_id) is None:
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
        return [self._to_item(findings_by_id[finding_id]) for finding_id in paged_ids], total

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
            filters.append(ScaFinding.status == status)

        return (
            select(ScaFinding.id)
            .join(ToolRun, ToolRun.id == ScaFinding.tool_run_id)
            .join(ProductComponent, ProductComponent.id == ScaFinding.product_component_id)
            .join(Vulnerability, Vulnerability.id == ScaFinding.vulnerability_id)
            .where(*filters)
            .order_by(ScaFinding.reported_severity, Vulnerability.vulnerability_id, ScaFinding.id)
        )

    @staticmethod
    def _to_item(finding: ScaFinding) -> dict:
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
            "status": finding.status,
            "evidence": finding.evidence,
        }
