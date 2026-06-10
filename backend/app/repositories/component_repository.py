from uuid import UUID

from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session
from sqlalchemy.sql import Select

from app.core.errors import EntityNotFoundError
from app.db.models import (
    AnalysisExecution,
    ComponentSourceEvidence,
    ProductComponent,
    ScaFinding,
    ToolRun,
    Vulnerability,
)


DIRECT_COMPONENT_ROLES = (
    "product_dependency",
    "optional_dependency",
    "dev_dependency",
    "runtime_dependency",
    "build_tool",
)

INVENTORY_SOURCE_TYPES = ("syft_sbom", "emba_sbom")
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "negligible", "unknown")

# Etiqueta legible para evidencias sin herramienta asociada (fuentes manuales).
# Las evidencias de Syft/EMBA sí tienen tool_run, por lo que muestran su tool_name real.
SOURCE_TYPE_LABELS = {
    "syft_sbom": "Syft",
    "emba_sbom": "EMBA",
    "manual_manifest": "Manifiesto manual",
    "manual_review": "Revisión manual",
    "external": "Fuente externa",
    "other": "Otra fuente",
}


class ComponentRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_components(
        self,
        execution_id: UUID,
        page: int,
        page_size: int,
        name: str | None = None,
        version: str | None = None,
        purl: str | None = None,
        component_role: str | None = None,
        included_in_product_build: bool | None = None,
        included_in_runtime_artifact: bool | None = None,
        review_status: str | None = None,
    ) -> tuple[list[ProductComponent], int]:
        if self.db.get(AnalysisExecution, execution_id) is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        statement = self._build_component_statement(
            execution_id=execution_id,
            name=name,
            version=version,
            purl=purl,
            component_role=component_role,
            included_in_product_build=included_in_product_build,
            included_in_runtime_artifact=included_in_runtime_artifact,
            review_status=review_status,
        )
        total = self._count_from_statement(statement)

        statement = statement.offset((page - 1) * page_size).limit(page_size)
        return list(self.db.scalars(statement).all()), total

    def list_inventory_items(
        self,
        execution_id: UUID,
        page: int,
        page_size: int,
        name: str | None = None,
        version: str | None = None,
        purl: str | None = None,
        component_role: str | None = None,
        included_in_product_build: bool | None = None,
        included_in_runtime_artifact: bool | None = None,
        review_status: str | None = None,
    ) -> tuple[list[dict], int]:
        components, total = self.list_components(
            execution_id=execution_id,
            page=page,
            page_size=page_size,
            name=name,
            version=version,
            purl=purl,
            component_role=component_role,
            included_in_product_build=included_in_product_build,
            included_in_runtime_artifact=included_in_runtime_artifact,
            review_status=review_status,
        )
        if not components:
            return [], total

        component_ids = [component.id for component in components]
        vulnerabilities_by_component = self._vulnerabilities_by_component(component_ids)
        detectors_by_component = self._detectors_by_component(component_ids)
        return [
            self._to_inventory_item(
                component,
                vulnerabilities_by_component.get(component.id, []),
                detectors_by_component.get(component.id, []),
            )
            for component in components
        ], total

    def inventory_summary(self, execution_id: UUID) -> dict:
        if self.db.get(AnalysisExecution, execution_id) is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        components = self._count_components(execution_id)
        direct_components = self._count_components(
            execution_id,
            ProductComponent.component_role.in_(DIRECT_COMPONENT_ROLES),
        )
        transitive_components = self._count_components(
            execution_id,
            ProductComponent.component_role == "transitive_dependency",
        )
        components_with_cve = self._count_components_with_cve(execution_id)
        components_to_review = self._count_components(
            execution_id,
            ProductComponent.review_status == "needs_review",
        )
        evidenced_components = self._count_components_with_inventory_evidence(execution_id)

        return {
            "components": components,
            "direct_components": direct_components,
            "transitive_components": transitive_components,
            "components_with_cve": components_with_cve,
            "components_to_review": components_to_review,
            "coverage_percent": round((evidenced_components / components) * 100) if components else 0,
            "source_counts": self._source_counts(execution_id),
        }

    @staticmethod
    def _build_component_statement(
        execution_id: UUID,
        name: str | None = None,
        version: str | None = None,
        purl: str | None = None,
        component_role: str | None = None,
        included_in_product_build: bool | None = None,
        included_in_runtime_artifact: bool | None = None,
        review_status: str | None = None,
    ) -> Select:
        filters = [ProductComponent.execution_id == execution_id]
        if name:
            filters.append(ProductComponent.name.ilike(f"%{name}%"))
        if version:
            filters.append(ProductComponent.version.ilike(f"%{version}%"))
        if purl:
            filters.append(ProductComponent.purl.ilike(f"%{purl}%"))
        if component_role:
            filters.append(ProductComponent.component_role == component_role)
        if included_in_product_build is not None:
            filters.append(ProductComponent.included_in_product_build == included_in_product_build)
        if included_in_runtime_artifact is not None:
            filters.append(ProductComponent.included_in_runtime_artifact == included_in_runtime_artifact)
        if review_status:
            filters.append(ProductComponent.review_status == review_status)

        return (
            select(ProductComponent)
            .where(*filters)
            .order_by(ProductComponent.name, ProductComponent.version, ProductComponent.id)
        )

    def _count_from_statement(self, statement: Select) -> int:
        return int(self.db.scalar(select(func.count()).select_from(statement.order_by(None).subquery())) or 0)

    def _count_components(self, execution_id: UUID, *filters) -> int:
        statement = select(func.count(ProductComponent.id)).where(
            ProductComponent.execution_id == execution_id,
            *filters,
        )
        return int(self.db.scalar(statement) or 0)

    def _count_components_with_cve(self, execution_id: UUID) -> int:
        statement = (
            select(func.count(distinct(ProductComponent.id)))
            .join(ScaFinding, ScaFinding.product_component_id == ProductComponent.id)
            .where(ProductComponent.execution_id == execution_id)
        )
        return int(self.db.scalar(statement) or 0)

    def _count_components_with_inventory_evidence(self, execution_id: UUID) -> int:
        statement = (
            select(func.count(distinct(ComponentSourceEvidence.product_component_id)))
            .join(
                ProductComponent,
                ProductComponent.id == ComponentSourceEvidence.product_component_id,
            )
            .where(
                ProductComponent.execution_id == execution_id,
                ComponentSourceEvidence.source_type.in_(INVENTORY_SOURCE_TYPES),
            )
        )
        return int(self.db.scalar(statement) or 0)

    def _source_counts(self, execution_id: UUID) -> dict[str, int]:
        statement = (
            select(
                ComponentSourceEvidence.source_type,
                func.count(distinct(ComponentSourceEvidence.product_component_id)),
            )
            .join(
                ProductComponent,
                ProductComponent.id == ComponentSourceEvidence.product_component_id,
            )
            .where(ProductComponent.execution_id == execution_id)
            .group_by(ComponentSourceEvidence.source_type)
        )
        return {source_type: int(total) for source_type, total in self.db.execute(statement).all()}

    def _detectors_by_component(self, component_ids: list[UUID]) -> dict[UUID, list[str]]:
        """Devuelve, por componente, las herramientas distintas que lo evidenciaron.

        Usa el nombre real de la herramienta (`tool_run.tool_name`) cuando existe; para
        evidencias manuales sin ejecución asociada cae a una etiqueta legible del
        `source_type`. La lista resultante está deduplicada y ordenada de forma estable.
        """
        statement = (
            select(
                ComponentSourceEvidence.product_component_id,
                ComponentSourceEvidence.source_type,
                ToolRun.tool_name,
            )
            .outerjoin(ToolRun, ToolRun.id == ComponentSourceEvidence.tool_run_id)
            .where(ComponentSourceEvidence.product_component_id.in_(component_ids))
        )
        detectors: dict[UUID, list[str]] = {component_id: [] for component_id in component_ids}
        for component_id, source_type, tool_name in self.db.execute(statement).all():
            label = tool_name or SOURCE_TYPE_LABELS.get(source_type, source_type)
            bucket = detectors.setdefault(component_id, [])
            if label not in bucket:
                bucket.append(label)
        for bucket in detectors.values():
            bucket.sort(key=str.lower)
        return detectors

    def _vulnerabilities_by_component(
        self,
        component_ids: list[UUID],
    ) -> dict[UUID, list[dict]]:
        statement = (
            select(ScaFinding, Vulnerability)
            .join(Vulnerability, Vulnerability.id == ScaFinding.vulnerability_id)
            .where(ScaFinding.product_component_id.in_(component_ids))
            .order_by(ScaFinding.reported_severity, Vulnerability.vulnerability_id, ScaFinding.id)
        )
        grouped: dict[UUID, list[dict]] = {component_id: [] for component_id in component_ids}
        for finding, vulnerability in self.db.execute(statement).all():
            grouped.setdefault(finding.product_component_id, []).append(
                {
                    "id": finding.id,
                    "vulnerability_id": vulnerability.vulnerability_id,
                    "source": vulnerability.source,
                    "base_severity": vulnerability.base_severity,
                    "reported_severity": finding.reported_severity,
                    "cvss_score": vulnerability.cvss_score,
                    "cwe_ids": vulnerability.cwe_ids,
                    "description": vulnerability.description,
                    "data_source_url": vulnerability.data_source_url,
                    "detection_phase": finding.detection_phase,
                    "fix_available": finding.fix_available,
                    "fix_versions": finding.fix_versions,
                    "status": finding.status,
                }
            )
        return grouped

    @staticmethod
    def _to_inventory_item(
        component: ProductComponent,
        vulnerabilities: list[dict],
        detected_by: list[str],
    ) -> dict:
        fix_versions = sorted(
            {
                vulnerability["fix_versions"]
                for vulnerability in vulnerabilities
                if vulnerability["fix_available"] and vulnerability["fix_versions"]
            }
        )
        return {
            "component": component,
            "cve_count": len(vulnerabilities),
            "max_severity": _max_severity(
                [vulnerability["reported_severity"] for vulnerability in vulnerabilities]
            ),
            "fix_versions": fix_versions,
            "detected_by": detected_by,
            "vulnerabilities": vulnerabilities,
        }


def _max_severity(severities: list[str]) -> str | None:
    if not severities:
        return None
    return min(severities, key=_severity_rank)


def _severity_rank(severity: str) -> int:
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return len(SEVERITY_ORDER)
