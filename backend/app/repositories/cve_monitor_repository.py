from uuid import UUID

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session, joinedload
from sqlalchemy.sql import Select

from app.core.errors import EntityNotFoundError
from app.db.models import (
    AnalysisExecution,
    FindingTriage,
    ProductComponent,
    Project,
    ScaFinding,
    ToolRun,
    Vulnerability,
)
from app.repositories.finding_triage_repository import (
    FINDING_TYPE_SCA,
    FindingTriageRepository,
)
from app.repositories.sca_repository import ScaRepository


PENDING_TRIAGE_STATUSES = ("new", "unreviewed")
SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "negligible": 5,
    "unknown": 6,
}


class CveMonitorRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def monitor_executions(self, *, project_id: UUID, limit: int = 20) -> list[dict]:
        if self.db.get(Project, project_id) is None:
            raise EntityNotFoundError("project", str(project_id))

        statement = (
            select(AnalysisExecution)
            .where(
                AnalysisExecution.project_id == project_id,
                AnalysisExecution.execution_type == "offline_reanalysis",
            )
            .order_by(AnalysisExecution.started_at.desc(), AnalysisExecution.id.desc())
            .limit(limit)
        )
        executions = list(self.db.scalars(statement).all())
        return [
            self._monitor_run_to_item(
                monitor_execution=execution,
                comparison_execution=self._comparison_execution(execution),
            )
            for execution in executions
        ]

    def latest_monitor(
        self,
        *,
        project_id: UUID,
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
    ) -> dict | None:
        if self.db.get(Project, project_id) is None:
            raise EntityNotFoundError("project", str(project_id))

        monitor_execution = self._latest_offline_reanalysis(project_id)
        if monitor_execution is None:
            return None

        return self._monitor_payload(
            monitor_execution=monitor_execution,
            page=page,
            page_size=page_size,
            severity=severity,
            component=component,
            vulnerability_id=vulnerability_id,
            detection_phase=detection_phase,
            product_impact=product_impact,
            included_in_product_build=included_in_product_build,
            included_in_runtime_artifact=included_in_runtime_artifact,
            status=status,
        )

    def monitor_for_execution(
        self,
        *,
        project_id: UUID,
        monitor_execution_id: UUID,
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
    ) -> dict | None:
        if self.db.get(Project, project_id) is None:
            raise EntityNotFoundError("project", str(project_id))

        statement = (
            select(AnalysisExecution)
            .where(
                AnalysisExecution.id == monitor_execution_id,
                AnalysisExecution.project_id == project_id,
                AnalysisExecution.execution_type == "offline_reanalysis",
            )
            .limit(1)
        )
        monitor_execution = self.db.scalar(statement)
        if monitor_execution is None:
            return None

        return self._monitor_payload(
            monitor_execution=monitor_execution,
            page=page,
            page_size=page_size,
            severity=severity,
            component=component,
            vulnerability_id=vulnerability_id,
            detection_phase=detection_phase,
            product_impact=product_impact,
            included_in_product_build=included_in_product_build,
            included_in_runtime_artifact=included_in_runtime_artifact,
            status=status,
        )

    def visible_findings_for_monitor_execution(
        self,
        monitor_execution: AnalysisExecution,
    ) -> list[ScaFinding]:
        comparison_execution = self._comparison_execution(monitor_execution)
        return self._new_findings_for_comparison(
            monitor_execution=monitor_execution,
            comparison_execution=comparison_execution,
        )

    def new_findings_for_monitor_execution(
        self,
        monitor_execution: AnalysisExecution,
    ) -> list[ScaFinding]:
        comparison_execution = self._comparison_execution(monitor_execution)
        if comparison_execution is None:
            return []
        return self._new_findings_for_comparison(
            monitor_execution=monitor_execution,
            comparison_execution=comparison_execution,
        )

    def _new_findings_for_comparison(
        self,
        *,
        monitor_execution: AnalysisExecution,
        comparison_execution: AnalysisExecution | None,
    ) -> list[ScaFinding]:
        finding_ids = list(
            self.db.scalars(
                self._build_new_finding_id_statement(
                    monitor_execution=monitor_execution,
                    comparison_execution=comparison_execution,
                )
            ).all()
        )
        if not finding_ids:
            return []

        statement = (
            select(ScaFinding)
            .options(
                joinedload(ScaFinding.tool_run),
                joinedload(ScaFinding.component),
                joinedload(ScaFinding.vulnerability),
            )
            .where(ScaFinding.id.in_(finding_ids))
        )
        findings_by_id = {
            finding.id: finding for finding in self.db.scalars(statement).unique().all()
        }
        return [findings_by_id[finding_id] for finding_id in finding_ids if finding_id in findings_by_id]

    def _monitor_payload(
        self,
        *,
        monitor_execution: AnalysisExecution,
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
    ) -> dict:
        comparison_execution = self._comparison_execution(monitor_execution)
        new_finding_ids = self._build_new_finding_id_statement(
            monitor_execution=monitor_execution,
            comparison_execution=comparison_execution,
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
            self.db.scalar(
                select(func.count()).select_from(new_finding_ids.order_by(None).subquery())
            )
            or 0
        )
        paged_ids = list(
            self.db.scalars(new_finding_ids.offset((page - 1) * page_size).limit(page_size)).all()
        )

        return {
            "monitor_execution": self._execution_to_item(monitor_execution),
            "comparison_execution": (
                self._execution_to_item(comparison_execution) if comparison_execution else None
            ),
            "summary": self._summary(monitor_execution, comparison_execution),
            "findings": {
                "items": self._findings_by_ids(monitor_execution, paged_ids),
                "page": page,
                "page_size": page_size,
                "total": total,
            },
        }

    def _monitor_run_to_item(
        self,
        *,
        monitor_execution: AnalysisExecution,
        comparison_execution: AnalysisExecution | None,
    ) -> dict:
        return {
            "execution": self._execution_to_item(monitor_execution),
            "comparison_execution": (
                self._execution_to_item(comparison_execution) if comparison_execution else None
            ),
            "summary": self._summary(monitor_execution, comparison_execution),
        }

    def _latest_offline_reanalysis(self, project_id: UUID) -> AnalysisExecution | None:
        statement = (
            select(AnalysisExecution)
            .where(
                AnalysisExecution.project_id == project_id,
                AnalysisExecution.execution_type == "offline_reanalysis",
            )
            .order_by(AnalysisExecution.started_at.desc(), AnalysisExecution.id.desc())
            .limit(1)
        )
        return self.db.scalar(statement)

    def _comparison_execution(
        self,
        monitor_execution: AnalysisExecution,
    ) -> AnalysisExecution | None:
        if monitor_execution.execution_type == "offline_reanalysis":
            source_filters = []
            if monitor_execution.source_build_number is not None:
                source_filters.append(
                    AnalysisExecution.build_number == monitor_execution.source_build_number
                )
            if monitor_execution.source_pipeline_id:
                source_filters.append(
                    AnalysisExecution.pipeline_id == monitor_execution.source_pipeline_id
                )
            if source_filters:
                statement = (
                    select(AnalysisExecution)
                    .where(
                        AnalysisExecution.project_id == monitor_execution.project_id,
                        AnalysisExecution.execution_type == "ci_pipeline",
                        *source_filters,
                    )
                    .order_by(AnalysisExecution.started_at.desc(), AnalysisExecution.id.desc())
                    .limit(1)
                )
                source_execution = self.db.scalar(statement)
                if source_execution is not None:
                    return source_execution

        statement = (
            select(AnalysisExecution)
            .where(
                AnalysisExecution.project_id == monitor_execution.project_id,
                AnalysisExecution.started_at < monitor_execution.started_at,
                AnalysisExecution.execution_type == "ci_pipeline",
            )
            .order_by(AnalysisExecution.started_at.desc(), AnalysisExecution.id.desc())
            .limit(1)
        )
        return self.db.scalar(statement)

    def _summary(
        self,
        monitor_execution: AnalysisExecution,
        comparison_execution: AnalysisExecution | None,
    ) -> dict:
        unfiltered_statement = self._build_new_finding_id_statement(
            monitor_execution=monitor_execution,
            comparison_execution=comparison_execution,
        ).order_by(None)
        new_ids_subquery = unfiltered_statement.subquery()
        triage_status = func.coalesce(FindingTriage.status, ScaFinding.status)

        new_findings = int(
            self.db.scalar(select(func.count()).select_from(new_ids_subquery)) or 0
        )
        affected_components = int(
            self.db.scalar(
                select(func.count(func.distinct(ScaFinding.product_component_id))).where(
                    ScaFinding.id.in_(select(new_ids_subquery.c.id))
                )
            )
            or 0
        )
        pending_triage = int(
            self.db.scalar(
                select(func.count(ScaFinding.id))
                .join(ToolRun, ToolRun.id == ScaFinding.tool_run_id)
                .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
                .outerjoin(FindingTriage, self._triage_join_condition())
                .where(
                    ScaFinding.id.in_(select(new_ids_subquery.c.id)),
                    triage_status.in_(PENDING_TRIAGE_STATUSES),
                )
            )
            or 0
        )
        severities = list(
            self.db.scalars(
                select(ScaFinding.reported_severity).where(
                    ScaFinding.id.in_(select(new_ids_subquery.c.id))
                )
            ).all()
        )

        return {
            "total_findings": self._count_current_findings(monitor_execution.id),
            "new_findings": new_findings,
            "affected_components": affected_components,
            "max_severity": self._max_severity(severities),
            "pending_triage": pending_triage,
        }

    def _count_current_findings(self, execution_id: UUID) -> int:
        statement = (
            select(func.count(ScaFinding.id))
            .join(ToolRun, ToolRun.id == ScaFinding.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
        )
        return int(self.db.scalar(statement) or 0)

    def _findings_by_ids(
        self,
        execution: AnalysisExecution,
        finding_ids: list[UUID],
    ) -> list[dict]:
        if not finding_ids:
            return []

        statement = (
            select(ScaFinding)
            .options(
                joinedload(ScaFinding.tool_run),
                joinedload(ScaFinding.component),
                joinedload(ScaFinding.vulnerability),
            )
            .where(ScaFinding.id.in_(finding_ids))
        )
        findings_by_id = {
            finding.id: finding for finding in self.db.scalars(statement).unique().all()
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
            ScaRepository._to_item(
                findings_by_id[finding_id],
                triage_by_fingerprint.get(findings_by_id[finding_id].fingerprint or ""),
            )
            for finding_id in finding_ids
        ]

    def _build_new_finding_id_statement(
        self,
        *,
        monitor_execution: AnalysisExecution,
        comparison_execution: AnalysisExecution | None,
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
        filters = [ToolRun.execution_id == monitor_execution.id]
        if comparison_execution is not None:
            previous_fingerprints = (
                select(ScaFinding.fingerprint)
                .join(ToolRun, ToolRun.id == ScaFinding.tool_run_id)
                .where(
                    ToolRun.execution_id == comparison_execution.id,
                    ScaFinding.fingerprint.is_not(None),
                )
            )
            filters.append(ScaFinding.fingerprint.is_not(None))
            filters.append(ScaFinding.fingerprint.notin_(previous_fingerprints))

            previous_cves = self._previous_cve_ids_statement(comparison_execution)
            filters.append(Vulnerability.vulnerability_id.notin_(previous_cves))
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

        scope = self._build_finding_scope(filters)
        deduped_ids = self._dedupe_finding_ids(scope)
        return (
            select(ScaFinding.id)
            .join(ToolRun, ToolRun.id == ScaFinding.tool_run_id)
            .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
            .join(ProductComponent, ProductComponent.id == ScaFinding.product_component_id)
            .join(Vulnerability, Vulnerability.id == ScaFinding.vulnerability_id)
            .outerjoin(FindingTriage, self._triage_join_condition())
            .where(*filters, ScaFinding.id.in_(select(deduped_ids.c.id)))
            .order_by(ScaFinding.reported_severity, Vulnerability.vulnerability_id, ScaFinding.id)
        )

    def _build_finding_scope(self, filters: list) -> Select:
        return (
            select(ScaFinding.id, ScaFinding.fingerprint)
            .join(ToolRun, ToolRun.id == ScaFinding.tool_run_id)
            .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
            .join(ProductComponent, ProductComponent.id == ScaFinding.product_component_id)
            .join(Vulnerability, Vulnerability.id == ScaFinding.vulnerability_id)
            .outerjoin(FindingTriage, self._triage_join_condition())
            .where(*filters)
        )

    @staticmethod
    def _dedupe_finding_ids(scope: Select) -> Select:
        scope_subquery = scope.subquery()
        ranked = (
            select(
                scope_subquery.c.id.label("id"),
                scope_subquery.c.fingerprint.label("fingerprint"),
                func.row_number()
                .over(
                    partition_by=scope_subquery.c.fingerprint,
                    order_by=scope_subquery.c.id,
                )
                .label("row_number"),
            )
        ).subquery()
        return (
            select(ranked.c.id)
            .where(
                ranked.c.fingerprint.is_(None)
                | (ranked.c.row_number == 1)
            )
            .subquery()
        )

    @staticmethod
    def _triage_join_condition():
        return and_(
            FindingTriage.project_id == AnalysisExecution.project_id,
            FindingTriage.finding_type == FINDING_TYPE_SCA,
            FindingTriage.fingerprint == ScaFinding.fingerprint,
        )

    @staticmethod
    def _previous_cve_ids_statement(comparison_execution: AnalysisExecution) -> Select:
        return (
            select(Vulnerability.vulnerability_id)
            .join(ScaFinding, ScaFinding.vulnerability_id == Vulnerability.id)
            .join(ToolRun, ToolRun.id == ScaFinding.tool_run_id)
            .where(ToolRun.execution_id == comparison_execution.id)
            .distinct()
        )

    @staticmethod
    def _execution_to_item(execution: AnalysisExecution) -> dict:
        return {
            "id": execution.id,
            "execution_type": execution.execution_type,
            "build_number": execution.build_number,
            "branch": execution.branch,
            "commit_sha": execution.commit_sha,
            "started_at": execution.started_at,
            "finished_at": execution.finished_at,
            "status": execution.status,
            "trigger_type": execution.trigger_type,
            "vulnerability_bundle_id": execution.vulnerability_bundle_id,
        }

    @staticmethod
    def _max_severity(severities: list[str]) -> str | None:
        if not severities:
            return None
        return min(
            severities,
            key=lambda severity: SEVERITY_RANK.get(severity, SEVERITY_RANK["unknown"]),
        )
