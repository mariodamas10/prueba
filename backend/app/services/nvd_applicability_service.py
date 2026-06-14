from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Iterable

from app.domain.cpe23 import (
    Cpe23,
    CpeCompatibilityStatus,
    CpeValueKind,
    compare_cpe23,
    parse_cpe23,
)
from app.domain.versioning import (
    GenericDottedVersionComparator,
    VersionComparisonResult,
    VersionConstraint,
    VersionConstraintEvaluation,
    VersionConstraintStatus,
    evaluate_version_constraint,
)


class ApplicabilityStatus(StrEnum):
    APPLICABLE = "applicable"
    NOT_APPLICABLE = "not_applicable"
    INDETERMINATE = "indeterminate"


class IdentityStatus(StrEnum):
    EXACT = "exact"
    COMPATIBLE = "compatible"
    INCOMPATIBLE = "incompatible"
    INDETERMINATE = "indeterminate"


class ConfigurationStatus(StrEnum):
    SATISFIED = "satisfied"
    NOT_SATISFIED = "not_satisfied"
    INDETERMINATE = "indeterminate"


class TriState(StrEnum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class _MatchEvaluation:
    configuration_index: int
    node_path: str
    criteria: str
    vulnerable: bool
    identity_status: IdentityStatus
    identity_reasons: tuple[str, ...]
    version: VersionConstraintEvaluation
    result: TriState
    constraint: VersionConstraint


@dataclass
class _EvaluationTrace:
    matches: list[_MatchEvaluation] = field(default_factory=list)
    evaluated_nodes: list[dict[str, Any]] = field(default_factory=list)
    unresolved_conditions: list[dict[str, Any]] = field(default_factory=list)
    reason_codes: list[str] = field(default_factory=list)


class NvdApplicabilityService:
    """Evaluate NVD applicability with pure CPE, version and three-valued logic."""

    def evaluate(
        self,
        *,
        observed_version: str | None,
        observed_cpe: str | None,
        scanner_cpes: Iterable[str] = (),
        nvd_context: dict[str, Any],
    ) -> dict[str, Any]:
        parsed_observed = parse_cpe23(observed_cpe)
        effective_observed_version = observed_version or (
            parsed_observed.version.value
            if parsed_observed
            and parsed_observed.version.kind == CpeValueKind.VALUE
            else None
        )
        observed_version_conflict = _observed_version_conflicts_with_cpe(
            observed_version,
            parsed_observed,
        )
        scanner_candidates = tuple(dict.fromkeys(cpe for cpe in scanner_cpes if cpe))
        trace = _EvaluationTrace()
        configurations = _configurations(nvd_context)

        configuration_results: list[TriState] = []
        for item in configurations:
            configuration_index = item["configuration_index"]
            configuration = item["configuration"]
            result = self._evaluate_container(
                configuration,
                configuration_index=configuration_index,
                node_path=f"configurations[{configuration_index}]",
                observed_version=effective_observed_version,
                observed_cpe=parsed_observed,
                observed_cpe_raw=observed_cpe,
                trace=trace,
            )
            configuration_results.append(result)

        configurations_complete = _configurations_complete(nvd_context, configurations)
        combined = _combine(configuration_results, "OR")
        if combined == TriState.FALSE and not configurations_complete:
            combined = TriState.UNKNOWN
            trace.reason_codes.append("incomplete_configuration_set_cannot_prove_negative")

        identity = _aggregate_identity(
            trace.matches,
            observed_cpe=observed_cpe,
            scanner_cpes=scanner_candidates,
        )
        if observed_version_conflict:
            identity["status"] = IdentityStatus.INDETERMINATE.value
            identity["reason_codes"].append(
                "observed_version_conflicts_with_observed_cpe"
            )
        version = _aggregate_version(trace.matches, effective_observed_version)
        configuration = _configuration_output(
            combined,
            complete=configurations_complete,
            trace=trace,
        )
        overall = _overall_status(
            combined=combined,
            complete=configurations_complete,
            matches=trace.matches,
            identity_status=IdentityStatus(identity["status"]),
            version_status=VersionConstraintStatus(version["status"]),
        )
        limitations = _limitations(
            overall=overall,
            observed_cpe=observed_cpe,
            observed_version_conflict=observed_version_conflict,
            scanner_cpes=scanner_candidates,
            nvd_context=nvd_context,
            identity=identity,
            version=version,
            configuration=configuration,
        )

        return {
            "evaluation_status": overall.value,
            "identity_evaluation": identity,
            "version_evaluation": version,
            "configuration_evaluation": configuration,
            "limitations": limitations,
            "facts_for_model": _facts_for_model(
                overall=overall,
                identity=identity,
                version=version,
                configuration=configuration,
            ),
        }

    def _evaluate_container(
        self,
        value: dict[str, Any],
        *,
        configuration_index: int,
        node_path: str,
        observed_version: str | None,
        observed_cpe: Cpe23 | None,
        observed_cpe_raw: str | None,
        trace: _EvaluationTrace,
    ) -> TriState:
        operator = _operator(value.get("operator"))
        values: list[TriState] = []

        matches = value.get("cpeMatch")
        if not isinstance(matches, list):
            matches = value.get("cpe_match")
        if isinstance(matches, list):
            for match_index, match in enumerate(matches):
                if not isinstance(match, dict):
                    continue
                evaluated = _evaluate_match(
                    match,
                    configuration_index=configuration_index,
                    node_path=f"{node_path}.cpeMatch[{match_index}]",
                    observed_version=observed_version,
                    observed_cpe=observed_cpe,
                    observed_cpe_raw=observed_cpe_raw,
                )
                trace.matches.append(evaluated)
                values.append(evaluated.result)
                if evaluated.result == TriState.UNKNOWN:
                    trace.unresolved_conditions.append(
                        {
                            "configuration_index": configuration_index,
                            "node_path": evaluated.node_path,
                            "criteria": evaluated.criteria,
                            "reason_codes": list(
                                dict.fromkeys(
                                    (
                                        *evaluated.identity_reasons,
                                        *evaluated.version.reason_codes,
                                    )
                                )
                            ),
                        }
                    )

        children = value.get("children")
        if isinstance(children, list):
            for child_index, child in enumerate(children):
                if isinstance(child, dict):
                    values.append(
                        self._evaluate_container(
                            child,
                            configuration_index=configuration_index,
                            node_path=f"{node_path}.children[{child_index}]",
                            observed_version=observed_version,
                            observed_cpe=observed_cpe,
                            observed_cpe_raw=observed_cpe_raw,
                            trace=trace,
                        )
                    )

        nodes = value.get("nodes")
        if isinstance(nodes, list):
            for node_index, node in enumerate(nodes):
                if isinstance(node, dict):
                    values.append(
                        self._evaluate_container(
                            node,
                            configuration_index=configuration_index,
                            node_path=f"{node_path}.nodes[{node_index}]",
                            observed_version=observed_version,
                            observed_cpe=observed_cpe,
                            observed_cpe_raw=observed_cpe_raw,
                            trace=trace,
                        )
                    )

        result = _combine(values, operator)
        negate = value.get("negate") is True
        if negate:
            result = _negate(result)
        trace.evaluated_nodes.append(
            {
                "configuration_index": configuration_index,
                "node_path": node_path,
                "operator": operator,
                "negate": negate,
                "result": result.value,
            }
        )
        return result


def scanner_found_cpes(scanner_evidence: list[dict[str, Any]] | None) -> tuple[str, ...]:
    values: list[str] = []
    for detail in scanner_evidence or []:
        found = detail.get("found")
        if not isinstance(found, dict):
            continue
        cpes = found.get("cpes")
        if isinstance(cpes, list):
            values.extend(cpe for cpe in cpes if isinstance(cpe, str) and cpe)
    return tuple(dict.fromkeys(values))


def _evaluate_match(
    match: dict[str, Any],
    *,
    configuration_index: int,
    node_path: str,
    observed_version: str | None,
    observed_cpe: Cpe23 | None,
    observed_cpe_raw: str | None,
) -> _MatchEvaluation:
    criteria_raw = _text(match.get("criteria")) or _text(match.get("cpe23Uri")) or ""
    criteria = parse_cpe23(criteria_raw)
    vulnerable = match.get("vulnerable") is True

    if observed_cpe is None or criteria is None:
        identity_status = IdentityStatus.INDETERMINATE
        identity_reasons = (
            "observed_cpe_missing_or_invalid"
            if observed_cpe is None
            else "nvd_cpe_missing_or_invalid",
        )
    else:
        compatibility = compare_cpe23(observed_cpe, criteria)
        identity_status = IdentityStatus(compatibility.status.value)
        identity_reasons = compatibility.reason_codes

    constraint = _version_constraint(criteria_raw, criteria, match)
    version = evaluate_version_constraint(observed_version, constraint)

    if identity_status == IdentityStatus.INCOMPATIBLE:
        result = TriState.FALSE if vulnerable else TriState.UNKNOWN
    elif identity_status == IdentityStatus.INDETERMINATE:
        result = TriState.UNKNOWN
    elif version.status == VersionConstraintStatus.OUTSIDE_RANGE:
        result = TriState.FALSE
    elif version.status == VersionConstraintStatus.INDETERMINATE:
        result = TriState.UNKNOWN
    else:
        result = TriState.TRUE

    return _MatchEvaluation(
        configuration_index=configuration_index,
        node_path=node_path,
        criteria=criteria_raw,
        vulnerable=vulnerable,
        identity_status=identity_status,
        identity_reasons=identity_reasons,
        version=version,
        result=result,
        constraint=constraint,
    )


def _version_constraint(
    criteria_raw: str,
    criteria: Cpe23 | None,
    match: dict[str, Any],
) -> VersionConstraint:
    criteria_version = criteria.version if criteria else None
    return VersionConstraint(
        criteria=criteria_raw,
        criteria_version=criteria_version.value if criteria_version else None,
        criteria_version_kind=(
            criteria_version.kind if criteria_version else CpeValueKind.ANY
        ),
        version_start_including=_text(
            match.get("versionStartIncluding")
            or match.get("version_start_including")
        ),
        version_start_excluding=_text(
            match.get("versionStartExcluding")
            or match.get("version_start_excluding")
        ),
        version_end_including=_text(
            match.get("versionEndIncluding")
            or match.get("version_end_including")
        ),
        version_end_excluding=_text(
            match.get("versionEndExcluding")
            or match.get("version_end_excluding")
        ),
    )


def _aggregate_identity(
    matches: list[_MatchEvaluation],
    *,
    observed_cpe: str | None,
    scanner_cpes: tuple[str, ...],
) -> dict[str, Any]:
    targets = [match for match in matches if match.vulnerable]
    positive = [
        match
        for match in targets
        if match.result == TriState.TRUE
        and match.identity_status in {IdentityStatus.EXACT, IdentityStatus.COMPATIBLE}
    ]
    if any(match.identity_status == IdentityStatus.EXACT for match in positive):
        status = IdentityStatus.EXACT
    elif positive:
        status = IdentityStatus.COMPATIBLE
    elif targets and all(
        match.identity_status == IdentityStatus.INCOMPATIBLE for match in targets
    ):
        status = IdentityStatus.INCOMPATIBLE
    else:
        status = IdentityStatus.INDETERMINATE

    relevant = positive or targets
    reasons = list(
        dict.fromkeys(
            reason
            for match in relevant
            for reason in match.identity_reasons
        )
    )
    if not observed_cpe and scanner_cpes:
        reasons.append("only_scanner_cpe_candidates_available")
        status = IdentityStatus.INDETERMINATE
    elif not observed_cpe:
        reasons.append("observed_component_cpe_missing")

    return {
        "status": status.value,
        "observed_cpe": observed_cpe,
        "scanner_candidate_cpes": list(scanner_cpes),
        "matched_nvd_cpes": list(
            dict.fromkeys(
                match.criteria
                for match in relevant
                if match.identity_status
                in {IdentityStatus.EXACT, IdentityStatus.COMPATIBLE}
            )
        ),
        "reason_codes": list(dict.fromkeys(reasons)),
    }


def _aggregate_version(
    matches: list[_MatchEvaluation],
    observed_version: str | None,
) -> dict[str, Any]:
    targets = [
        match
        for match in matches
        if match.vulnerable
        and match.identity_status in {IdentityStatus.EXACT, IdentityStatus.COMPATIBLE}
    ]
    positive = [
        match
        for match in targets
        if match.version.status
        in {VersionConstraintStatus.EXACT, VersionConstraintStatus.WITHIN_RANGE}
    ]
    if any(match.version.status == VersionConstraintStatus.EXACT for match in positive):
        status = VersionConstraintStatus.EXACT
    elif positive:
        status = VersionConstraintStatus.WITHIN_RANGE
    elif targets and all(
        match.version.status == VersionConstraintStatus.OUTSIDE_RANGE
        for match in targets
    ):
        status = VersionConstraintStatus.OUTSIDE_RANGE
    else:
        status = VersionConstraintStatus.INDETERMINATE

    relevant = positive or targets
    schemes = {match.version.comparison_scheme for match in relevant}
    return {
        "status": status.value,
        "observed_version": observed_version,
        "comparison_scheme": schemes.pop() if len(schemes) == 1 else "mixed_or_unavailable",
        "matched_constraints": [
            {
                "configuration_index": match.configuration_index,
                "node_path": match.node_path,
                "criteria": match.constraint.criteria,
                "version_start_including": match.constraint.version_start_including,
                "version_start_excluding": match.constraint.version_start_excluding,
                "version_end_including": match.constraint.version_end_including,
                "version_end_excluding": match.constraint.version_end_excluding,
                "result": match.version.status.value,
            }
            for match in relevant
        ],
        "reason_codes": list(
            dict.fromkeys(
                reason
                for match in relevant
                for reason in match.version.reason_codes
            )
        ),
    }


def _configuration_output(
    result: TriState,
    *,
    complete: bool,
    trace: _EvaluationTrace,
) -> dict[str, Any]:
    if result == TriState.TRUE:
        status = ConfigurationStatus.SATISFIED
    elif result == TriState.FALSE and complete:
        status = ConfigurationStatus.NOT_SATISFIED
    else:
        status = ConfigurationStatus.INDETERMINATE
    reasons = list(dict.fromkeys(trace.reason_codes))
    if not complete:
        reasons.append("nvd_configuration_context_incomplete")
    if trace.unresolved_conditions:
        reasons.append("nvd_configuration_contains_unresolved_conditions")
    return {
        "status": status.value,
        "complete": complete,
        "evaluated_nodes": trace.evaluated_nodes,
        "unresolved_conditions": trace.unresolved_conditions,
        "reason_codes": list(dict.fromkeys(reasons)),
    }


def _overall_status(
    *,
    combined: TriState,
    complete: bool,
    matches: list[_MatchEvaluation],
    identity_status: IdentityStatus,
    version_status: VersionConstraintStatus,
) -> ApplicabilityStatus:
    target_satisfied = any(
        match.vulnerable and match.result == TriState.TRUE for match in matches
    )
    if (
        combined == TriState.TRUE
        and target_satisfied
        and identity_status in {IdentityStatus.EXACT, IdentityStatus.COMPATIBLE}
        and version_status
        in {VersionConstraintStatus.EXACT, VersionConstraintStatus.WITHIN_RANGE}
    ):
        return ApplicabilityStatus.APPLICABLE
    if combined == TriState.FALSE and complete:
        return ApplicabilityStatus.NOT_APPLICABLE
    return ApplicabilityStatus.INDETERMINATE


def _configurations(nvd_context: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for fallback_index, item in enumerate(nvd_context.get("configurations") or []):
        if not isinstance(item, dict):
            continue
        configuration = item.get("configuration")
        if not isinstance(configuration, dict):
            continue
        index = item.get("configuration_index")
        result.append(
            {
                "configuration_index": index if isinstance(index, int) else fallback_index,
                "configuration": configuration,
            }
        )
    return result


def _configurations_complete(
    nvd_context: dict[str, Any],
    configurations: list[dict[str, Any]],
) -> bool:
    truncated = nvd_context.get(
        "configurations_truncated",
        nvd_context.get("truncated", False),
    )
    selection_basis = str(nvd_context.get("selection_basis") or "")
    selection_supports_negative = (
        selection_basis == "cve_only"
        or "component_cpe" in selection_basis
    )
    return bool(configurations) and not bool(truncated) and selection_supports_negative


def _combine(values: list[TriState], operator: str) -> TriState:
    if not values:
        return TriState.UNKNOWN
    if operator == "AND":
        if TriState.FALSE in values:
            return TriState.FALSE
        if TriState.UNKNOWN in values:
            return TriState.UNKNOWN
        return TriState.TRUE
    if TriState.TRUE in values:
        return TriState.TRUE
    if TriState.UNKNOWN in values:
        return TriState.UNKNOWN
    return TriState.FALSE


def _negate(value: TriState) -> TriState:
    if value == TriState.TRUE:
        return TriState.FALSE
    if value == TriState.FALSE:
        return TriState.TRUE
    return TriState.UNKNOWN


def _operator(value: Any) -> str:
    return str(value).upper() if str(value).upper() in {"AND", "OR"} else "OR"


def _limitations(
    *,
    overall: ApplicabilityStatus,
    observed_cpe: str | None,
    observed_version_conflict: bool,
    scanner_cpes: tuple[str, ...],
    nvd_context: dict[str, Any],
    identity: dict[str, Any],
    version: dict[str, Any],
    configuration: dict[str, Any],
) -> list[str]:
    limitations: list[str] = []
    if not observed_cpe:
        limitations.append(
            "No existe un CPE normalizado del componente independiente de los candidatos del escáner."
        )
    if scanner_cpes and observed_cpe in scanner_cpes:
        limitations.append(
            "El CPE normalizado coincide con el candidato de Grype y puede proceder de la misma observación."
        )
    if observed_version_conflict:
        limitations.append(
            "La versión normalizada del componente contradice la versión codificada en su CPE."
        )
    if _scanner_identity_conflicts(observed_cpe, scanner_cpes):
        limitations.append(
            "Los candidatos CPE de Grype incluyen una identidad incompatible con el CPE normalizado."
        )
    if nvd_context.get("retrieval_quality") != "complete":
        limitations.append("La recuperación del contexto NVD no está completa.")
    if not configuration["complete"]:
        limitations.append(
            "No se dispone de todas las expresiones de aplicabilidad NVD necesarias para una conclusión negativa."
        )
    if configuration["unresolved_conditions"]:
        limitations.append(
            "Existen condiciones de plataforma o entorno que el inventario disponible no permite resolver."
        )
    if version["status"] == VersionConstraintStatus.INDETERMINATE:
        limitations.append(
            "El formato o la ausencia de la versión impide una comparación determinista fiable."
        )
    if identity["status"] == IdentityStatus.INDETERMINATE:
        limitations.append("La identidad CPE no puede confirmarse de forma determinista.")
    if overall == ApplicabilityStatus.NOT_APPLICABLE and scanner_cpes:
        limitations.append(
            "La detección de Grype contradice la aplicabilidad publicada por NVD y requiere revisar la identidad usada por el escáner."
        )
    return list(dict.fromkeys(limitations))


def _facts_for_model(
    *,
    overall: ApplicabilityStatus,
    identity: dict[str, Any],
    version: dict[str, Any],
    configuration: dict[str, Any],
) -> list[str]:
    facts = [
        {
            ApplicabilityStatus.APPLICABLE: (
                "El cálculo determinista concluye que la expresión de aplicabilidad NVD se satisface."
            ),
            ApplicabilityStatus.NOT_APPLICABLE: (
                "El cálculo determinista concluye que la expresión completa de aplicabilidad NVD no se satisface."
            ),
            ApplicabilityStatus.INDETERMINATE: (
                "El cálculo determinista no puede resolver completamente la aplicabilidad NVD."
            ),
        }[overall]
    ]
    identity_fact = {
        IdentityStatus.EXACT.value: "El CPE observado coincide exactamente con un criterio NVD relevante.",
        IdentityStatus.COMPATIBLE.value: (
            "El CPE observado es semánticamente compatible con un criterio NVD relevante."
        ),
        IdentityStatus.INCOMPATIBLE.value: (
            "El CPE observado es incompatible con los criterios NVD vulnerables evaluados."
        ),
        IdentityStatus.INDETERMINATE.value: (
            "La compatibilidad CPE no puede resolverse con los datos disponibles."
        ),
    }
    version_fact = {
        VersionConstraintStatus.EXACT.value: (
            "La versión observada coincide exactamente con una versión indicada por NVD."
        ),
        VersionConstraintStatus.WITHIN_RANGE.value: (
            "La versión observada está dentro de un intervalo de versiones publicado por NVD."
        ),
        VersionConstraintStatus.OUTSIDE_RANGE.value: (
            "La versión observada queda fuera de los intervalos NVD relevantes evaluados."
        ),
        VersionConstraintStatus.INDETERMINATE.value: (
            "La versión observada no puede compararse de forma determinista con los límites NVD."
        ),
    }
    facts.extend((identity_fact[identity["status"]], version_fact[version["status"]]))
    if configuration["unresolved_conditions"]:
        facts.append(
            "Quedan condiciones ambientales o de plataforma sin resolver en el árbol NVD."
        )
    return facts


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def _observed_version_conflicts_with_cpe(
    observed_version: str | None,
    observed_cpe: Cpe23 | None,
) -> bool:
    if (
        not observed_version
        or observed_cpe is None
        or observed_cpe.version.kind != CpeValueKind.VALUE
        or not observed_cpe.version.value
    ):
        return False
    cpe_version = observed_cpe.version.value
    comparison = GenericDottedVersionComparator().compare(
        observed_version,
        cpe_version,
    )
    if comparison == VersionComparisonResult.INDETERMINATE:
        return observed_version.strip().lower() != cpe_version.strip().lower()
    return comparison != VersionComparisonResult.EQUAL


def _scanner_identity_conflicts(
    observed_cpe: str | None,
    scanner_cpes: tuple[str, ...],
) -> bool:
    parsed_observed = parse_cpe23(observed_cpe)
    if parsed_observed is None:
        return False
    for candidate in scanner_cpes:
        parsed_candidate = parse_cpe23(candidate)
        if parsed_candidate is None:
            continue
        if compare_cpe23(
            parsed_observed,
            parsed_candidate,
        ).status == CpeCompatibilityStatus.INCOMPATIBLE:
            return True
    return False
