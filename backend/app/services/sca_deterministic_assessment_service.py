from __future__ import annotations

import hashlib
import json
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.config import Settings
from app.core.errors import EntityNotFoundError
from app.db.models import AnalysisExecution, ProductComponent, ScaFinding, ToolRun
from app.repositories.nvd_context_repository import NvdContextRepository
from app.repositories.sca_deterministic_assessment_repository import (
    ScaDeterministicAssessmentRepository,
)
from app.schemas.sca_assessment import ScaDeterministicEvaluation
from app.services.nvd_applicability_service import (
    NvdApplicabilityService,
    scanner_found_cpes,
)
from app.services.sca_assessment_errors import ScaAssessmentIdentityError


SCA_ASSESSMENT_RULE_VERSION = "sca-deterministic-v1"


class ScaDeterministicAssessmentService:
    def __init__(
        self,
        db: Session,
        *,
        settings: Settings,
        nvd_context_repository: NvdContextRepository | None = None,
        applicability_service: NvdApplicabilityService | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self.nvd_context_repository = nvd_context_repository
        self.applicability_service = applicability_service or NvdApplicabilityService()

    def evaluate(self, *, finding_id: UUID):
        finding = self._get_sca_finding(finding_id)
        project_id, fingerprint = _assessment_identity(finding)
        context = self._build_context(finding)
        context_sha256 = _context_sha256(context)
        bundle_id = finding.tool_run.execution.vulnerability_bundle_id
        repository = ScaDeterministicAssessmentRepository(self.db)
        existing = repository.get_for_context(
            project_id=project_id,
            fingerprint=fingerprint,
            vulnerability_bundle_id=bundle_id,
            context_sha256=context_sha256,
            rule_version=SCA_ASSESSMENT_RULE_VERSION,
        )
        if existing is not None:
            return existing

        evaluation = build_deterministic_evaluation(context)
        return repository.create_for_context(
            project_id=project_id,
            fingerprint=fingerprint,
            finding_id=finding_id,
            vulnerability_bundle_id=bundle_id,
            context_sha256=context_sha256,
            rule_version=SCA_ASSESSMENT_RULE_VERSION,
            context_snapshot=context,
            evaluation=evaluation,
        )

    def _build_context(self, finding: ScaFinding) -> dict[str, Any]:
        execution = finding.tool_run.execution
        repository = self.nvd_context_repository or NvdContextRepository(
            allowed_root=self.settings.nvd_context_root,
            max_configurations=self.settings.nvd_max_configurations,
            max_context_chars=self.settings.nvd_max_context_chars,
        )
        nvd_context = repository.retrieve(
            bundle=execution.vulnerability_bundle,
            cve_id=finding.vulnerability.vulnerability_id,
            component_cpe=finding.component.cpe,
            scanner_evidence=finding.scanner_evidence,
        )
        deterministic = self.applicability_service.evaluate(
            observed_version=finding.component.version,
            observed_cpe=finding.component.cpe,
            scanner_cpes=scanner_found_cpes(finding.scanner_evidence),
            nvd_context=nvd_context,
        )
        return build_assessment_context(
            finding,
            nvd_context=nvd_context,
            deterministic_applicability=deterministic,
        )

    def _get_sca_finding(self, finding_id: UUID) -> ScaFinding:
        statement = (
            select(ScaFinding)
            .options(
                joinedload(ScaFinding.tool_run)
                .joinedload(ToolRun.execution)
                .joinedload(AnalysisExecution.vulnerability_bundle),
                joinedload(ScaFinding.component).joinedload(
                    ProductComponent.source_evidence
                ),
                joinedload(ScaFinding.vulnerability),
            )
            .where(ScaFinding.id == finding_id)
        )
        finding = self.db.scalars(statement).unique().one_or_none()
        if finding is None:
            raise EntityNotFoundError("sca_finding", str(finding_id))
        return finding


def build_assessment_context(
    finding: ScaFinding,
    *,
    nvd_context: dict[str, Any],
    deterministic_applicability: dict[str, Any],
) -> dict[str, Any]:
    component = finding.component
    identity_independence = _component_identity_independence(component)
    configurations_complete = bool(
        deterministic_applicability["configuration_evaluation"]["complete"]
    )
    circular_identity = bool(
        component.cpe
        and component.cpe
        in deterministic_applicability["identity_evaluation"]["scanner_candidate_cpes"]
    )
    return {
        "context_schema_version": 1,
        "vulnerability": {
            "id": finding.vulnerability.vulnerability_id,
        },
        "observed_component": {
            "name": component.name,
            "version": component.version,
            "purl": component.purl,
            "cpe": component.cpe,
            "identity_provenance": _component_identity_provenance(component),
        },
        "product_presence": {
            "included_in_product_build": component.included_in_product_build,
            "included_in_runtime_artifact": component.included_in_runtime_artifact,
        },
        "nvd_context": {
            "bundle": nvd_context.get("bundle"),
            "retrieval_quality": nvd_context.get("retrieval_quality"),
            "selection_basis": nvd_context.get("selection_basis"),
            "configurations_truncated": bool(
                nvd_context.get(
                    "configurations_truncated",
                    nvd_context.get("truncated", False),
                )
            ),
        },
        "deterministic_applicability": deterministic_applicability,
        "data_quality": {
            "component_identity_strength": _component_identity_strength(component),
            "component_identity_independence": identity_independence,
            "nvd_retrieval_quality": nvd_context.get("retrieval_quality"),
            "nvd_context_complete": configurations_complete,
            "circular_identity_evidence_risk": circular_identity,
            "version_comparison_reliability": _version_comparison_reliability(
                deterministic_applicability
            ),
        },
    }


def build_deterministic_evaluation(
    context: dict[str, Any],
) -> ScaDeterministicEvaluation:
    deterministic = context["deterministic_applicability"]
    presence = context["product_presence"]
    quality = context["data_quality"]
    product_present = bool(
        presence["included_in_product_build"]
        or presence["included_in_runtime_artifact"]
    )
    status = deterministic["evaluation_status"]

    if status == "not_applicable":
        verdict = "probable_false_positive"
    elif status == "applicable" and product_present and quality["nvd_context_complete"]:
        verdict = "probable_true_positive"
    else:
        verdict = "needs_review"

    confidence = _confidence(
        verdict=verdict,
        product_present=product_present,
        quality=quality,
        deterministic=deterministic,
    )
    limitations = _limitations(context, verdict)
    return ScaDeterministicEvaluation(
        verdict=verdict,
        confidence=confidence,
        summary=_summary(verdict, deterministic, product_present),
        applicability_summary=_applicability_summary(deterministic),
        identity_summary=_identity_summary(deterministic),
        version_summary=_version_summary(deterministic),
        configuration_summary=_configuration_summary(deterministic),
        presence_summary=_presence_summary(presence),
        supporting_evidence=_supporting_evidence(context, verdict),
        conflicting_evidence=_conflicting_evidence(context),
        limitations=limitations,
        analyst_checks=_analyst_checks(context, verdict),
    )


def _assessment_identity(finding: ScaFinding) -> tuple[UUID, str]:
    if not finding.fingerprint:
        raise ScaAssessmentIdentityError(
            "El hallazgo SCA no tiene un fingerprint estable para reutilizar la evaluación."
        )
    return finding.tool_run.execution.project_id, finding.fingerprint


def _context_sha256(context: dict[str, Any]) -> str:
    serialized = json.dumps(
        context,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _component_identity_strength(component: Any) -> str:
    if getattr(component, "manually_reviewed", False) and (component.purl or component.cpe):
        return "strong"
    if component.purl and component.cpe:
        return "moderate"
    if component.purl or component.cpe:
        return "weak"
    return "very_weak"


def _component_identity_independence(component: Any) -> str:
    if getattr(component, "manually_reviewed", False):
        return "independent"
    source_types = {
        evidence.source_type
        for evidence in getattr(component, "source_evidence", []) or []
        if getattr(evidence, "source_type", None)
    }
    independent_sources = source_types & {
        "manual_manifest",
        "manual_review",
        "syft_sbom",
        "emba_sbom",
    }
    if len(independent_sources) >= 2 or "manual_review" in independent_sources:
        return "independent"
    if independent_sources:
        return "single_inventory_source"
    if source_types == {"external"}:
        return "scanner_only"
    return "unknown"


def _component_identity_provenance(component: Any) -> list[str]:
    return sorted(
        {
            evidence.source_type
            for evidence in getattr(component, "source_evidence", []) or []
            if getattr(evidence, "source_type", None)
        }
    )


def _version_comparison_reliability(deterministic: dict[str, Any]) -> str:
    version = deterministic["version_evaluation"]
    if version["status"] == "indeterminate":
        return "indeterminate"
    if version["comparison_scheme"] == "generic_dotted":
        return "supported_generic_dotted"
    if version["comparison_scheme"] == "exact_text":
        return "exact_text_only"
    return "mixed_or_unavailable"


def _confidence(
    *,
    verdict: str,
    product_present: bool,
    quality: dict[str, Any],
    deterministic: dict[str, Any],
) -> str:
    independent = quality["component_identity_independence"] == "independent"
    complete = quality["nvd_context_complete"]
    circular = quality["circular_identity_evidence_risk"]
    if verdict == "needs_review":
        if deterministic["evaluation_status"] == "applicable" and not product_present:
            return "medium"
        return "low"
    if independent and complete and not circular:
        return "high"
    return "medium"


def _summary(
    verdict: str,
    deterministic: dict[str, Any],
    product_present: bool,
) -> str:
    if verdict == "probable_false_positive":
        return (
            "La aplicabilidad publicada por NVD no se satisface para la identidad, "
            "versión y configuración evaluadas con contexto completo."
        )
    if verdict == "probable_true_positive":
        return (
            "La aplicabilidad publicada por NVD se satisface y el componente está "
            "registrado en el producto. Esto respalda la correspondencia SCA, pero no "
            "demuestra la explotabilidad efectiva."
        )
    if deterministic["evaluation_status"] == "applicable" and not product_present:
        return (
            "La versión cumple los criterios NVD, pero no consta la presencia del componente "
            "en la compilación ni en el artefacto de ejecución."
        )
    return (
        "Los datos disponibles no permiten resolver de forma concluyente la aplicabilidad "
        "publicada por NVD."
    )


def _applicability_summary(deterministic: dict[str, Any]) -> str:
    return {
        "applicable": (
            "El árbol lógico NVD contiene una rama vulnerable satisfecha por la identidad "
            "y la versión observadas."
        ),
        "not_applicable": (
            "El conjunto completo de configuraciones NVD evaluado no contiene una rama "
            "vulnerable satisfecha."
        ),
        "indeterminate": (
            "La aplicabilidad NVD conserva al menos una condición no resoluble con el "
            "inventario disponible."
        ),
    }[deterministic["evaluation_status"]]


def _identity_summary(deterministic: dict[str, Any]) -> str:
    identity = deterministic["identity_evaluation"]
    observed = identity["observed_cpe"] or "sin CPE observado"
    return {
        "exact": f"El CPE observado ({observed}) coincide exactamente con un criterio NVD.",
        "compatible": (
            f"El CPE observado ({observed}) coincide en tipo, proveedor y producto "
            "con un criterio NVD relevante."
        ),
        "incompatible": (
            f"El CPE observado ({observed}) es incompatible con los criterios NVD "
            "vulnerables evaluados."
        ),
        "indeterminate": (
            "La identidad CPE no puede compararse de forma concluyente con los criterios NVD."
        ),
    }[identity["status"]]


def _version_summary(deterministic: dict[str, Any]) -> str:
    version = deterministic["version_evaluation"]
    observed = version["observed_version"] or "desconocida"
    constraints = version["matched_constraints"]
    interval = _first_interval(constraints)
    return {
        "within_range": (
            f"La versión observada {observed} está dentro del intervalo afectado {interval}."
        ),
        "outside_range": (
            f"La versión observada {observed} está fuera del intervalo afectado {interval}."
        ),
        "exact": f"La versión observada {observed} coincide exactamente con el criterio NVD.",
        "indeterminate": (
            f"La versión observada {observed} no puede compararse mediante un esquema soportado."
        ),
    }[version["status"]]


def _first_interval(constraints: list[dict[str, Any]]) -> str:
    if not constraints:
        return "publicado por NVD"
    item = constraints[0]
    parts: list[str] = []
    if item.get("version_start_including"):
        parts.append(f">= {item['version_start_including']}")
    if item.get("version_start_excluding"):
        parts.append(f"> {item['version_start_excluding']}")
    if item.get("version_end_including"):
        parts.append(f"<= {item['version_end_including']}")
    if item.get("version_end_excluding"):
        parts.append(f"< {item['version_end_excluding']}")
    return " y ".join(parts) or "exacto publicado por NVD"


def _configuration_summary(deterministic: dict[str, Any]) -> str:
    configuration = deterministic["configuration_evaluation"]
    return {
        "satisfied": "La expresión lógica de configuración NVD se ha evaluado como satisfecha.",
        "not_satisfied": (
            "La expresión lógica completa de configuración NVD se ha evaluado como no satisfecha."
        ),
        "indeterminate": (
            "La configuración NVD contiene datos incompletos o condiciones de plataforma "
            "que no pueden resolverse."
        ),
    }[configuration["status"]]


def _presence_summary(presence: dict[str, bool]) -> str:
    build = presence["included_in_product_build"]
    runtime = presence["included_in_runtime_artifact"]
    if build and runtime:
        return (
            "El inventario registra el componente tanto en la compilación "
            "como en tiempo de ejecución."
        )
    if runtime:
        return "El inventario registra el componente en el artefacto de ejecución."
    if build:
        return (
            "El inventario registra el componente en la compilación, pero no confirma "
            "su presencia en tiempo de ejecución."
        )
    return (
        "El inventario no registra el componente en la compilación ni en tiempo de ejecución."
    )


def _supporting_evidence(context: dict[str, Any], verdict: str) -> list[str]:
    deterministic = context["deterministic_applicability"]
    evidence = list(deterministic["facts"])
    if verdict == "probable_true_positive":
        evidence.append(_presence_summary(context["product_presence"]))
    if context["data_quality"]["nvd_context_complete"]:
        evidence.append("Las configuraciones NVD necesarias se recuperaron sin truncamiento.")
    return list(dict.fromkeys(evidence))


def _conflicting_evidence(context: dict[str, Any]) -> list[str]:
    deterministic = context["deterministic_applicability"]
    conflicts: list[str] = []
    if (
        deterministic["evaluation_status"] == "not_applicable"
        and deterministic["identity_evaluation"]["scanner_candidate_cpes"]
    ):
        conflicts.append(
            "El escáner reportó la CVE, pero la aplicabilidad NVD completa no se satisface."
        )
    if context["data_quality"]["circular_identity_evidence_risk"]:
        conflicts.append(
            "El CPE normalizado coincide con el candidato del escáner y puede proceder "
            "de la misma observación."
        )
    return conflicts


def _limitations(context: dict[str, Any], verdict: str) -> list[str]:
    deterministic = context["deterministic_applicability"]
    quality = context["data_quality"]
    limitations = list(deterministic["limitations"])
    if quality["component_identity_independence"] != "independent":
        limitations.append(
            "La identidad no ha sido confirmada por dos fuentes independientes o revisión manual."
        )
    if verdict == "probable_true_positive":
        limitations.extend(
            (
                "No se ha comprobado si el fabricante aplicó un backport de seguridad.",
                "No se ha demostrado que la funcionalidad vulnerable esté habilitada o sea alcanzable.",
            )
        )
    return list(dict.fromkeys(limitations))


def _analyst_checks(context: dict[str, Any], verdict: str) -> list[str]:
    deterministic = context["deterministic_applicability"]
    quality = context["data_quality"]
    component = context["observed_component"]
    checks: list[str] = []
    if quality["component_identity_independence"] != "independent":
        checks.append(
            "Inspeccionar el manifiesto, gestor de paquetes o metadatos del binario final "
            f"para confirmar la identidad de {component['name']}."
        )
    if deterministic["version_evaluation"]["status"] == "indeterminate":
        checks.append(
            "Extraer la versión desde el paquete o binario desplegado y compararla con los "
            "límites NVD mostrados."
        )
    if deterministic["configuration_evaluation"]["unresolved_conditions"]:
        checks.append(
            "Revisar las condiciones de plataforma pendientes del árbol NVD y contrastarlas "
            "con el sistema operativo y arquitectura del producto."
        )
    if not (
        context["product_presence"]["included_in_product_build"]
        or context["product_presence"]["included_in_runtime_artifact"]
    ):
        checks.append(
            f"Buscar {component['name']} en el SBOM y en el sistema de archivos del artefacto final."
        )
    if verdict == "probable_true_positive":
        checks.extend(
            (
                "Consultar el advisory local del fabricante o del distribuidor para comprobar "
                "si la versión incorpora un backport.",
                "Inspeccionar opciones de compilación, símbolos o módulos cargados para confirmar "
                "que la funcionalidad vulnerable está incluida.",
            )
        )
    if verdict == "probable_false_positive":
        checks.append(
            "Comparar el CPE y la versión usados por el escáner con los criterios NVD mostrados "
            "antes de confirmar el falso positivo."
        )
    if not checks:
        checks.append(
            "Contrastar el CPE y la versión observados con el paquete o binario del artefacto final."
        )
    return list(dict.fromkeys(checks))
