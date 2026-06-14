from __future__ import annotations

import logging
import unicodedata
from typing import Any

from app.integrations.ollama import OllamaClient, OllamaError, OllamaGeneration
from app.schemas.ai import AiTriageContent


logger = logging.getLogger(__name__)


def generate_validated_triage(
    *,
    client: OllamaClient,
    model: str,
    system_prompt: str,
    user_prompt: str,
    context: dict[str, Any],
    keep_alive: str,
    context_window: int,
    max_output_tokens: int,
) -> OllamaGeneration[AiTriageContent]:
    first_generation: OllamaGeneration[AiTriageContent] | None = None
    correction_reasons: list[str] = []

    for attempt in range(2):
        prompt = (
            user_prompt
            if attempt == 0
            else _corrective_prompt(user_prompt, correction_reasons)
        )
        try:
            generation = client.generate(
                model=model,
                system_prompt=system_prompt,
                user_prompt=prompt,
                output_model=AiTriageContent,
                keep_alive=keep_alive,
                context_window=context_window,
                max_output_tokens=max_output_tokens,
            )
        except OllamaError as exc:
            if attempt == 0 and "contract validation" in str(exc).lower():
                correction_reasons = ["structured_contract_invalid"]
                continue
            raise

        violations = triage_output_violations(generation.content, context)
        if not violations:
            if first_generation is None:
                return generation
            return OllamaGeneration(
                content=generation.content,
                input_tokens=_sum_optional(
                    first_generation.input_tokens,
                    generation.input_tokens,
                ),
                output_tokens=_sum_optional(
                    first_generation.output_tokens,
                    generation.output_tokens,
                ),
                total_duration_ms=_sum_optional(
                    first_generation.total_duration_ms,
                    generation.total_duration_ms,
                ),
            )
        if attempt == 1:
            logger.warning(
                "Ollama SCA triage rejected after corrective retry: %s",
                ",".join(violations),
            )
            raise OllamaError(
                "Ollama SCA triage failed objective validation after one corrective retry"
            )
        first_generation = generation
        correction_reasons = violations

    raise OllamaError("Ollama SCA triage validation failed")


def triage_output_violations(
    content: AiTriageContent,
    context: dict[str, Any],
) -> list[str]:
    violations: list[str] = []
    text_values = list(_natural_language_values(content.model_dump()))
    normalized_values = [_normalized_text(value) for value in text_values]

    forbidden = {
        "configurations are logical applicability expressions": "internal_instruction_leaked",
        "candidate_detection_only": "internal_identifier_leaked",
        "normalized_inventory_flags": "internal_identifier_leaked",
        "selection_basis": "internal_identifier_leaked",
        "deterministic_applicability": "internal_identifier_leaked",
        "reason_codes": "internal_identifier_leaked",
        "context_schema_version": "internal_identifier_leaked",
        "versionconstraint": "scanner_constraint_presented_as_output_fact",
    }
    for text in normalized_values:
        for phrase, code in forbidden.items():
            if phrase in text:
                violations.append(code)

    for check in content.analyst_checks:
        normalized_check = _normalized_text(check)
        if any(
            phrase in normalized_check
            for phrase in (
                "verificar la veracidad",
                "revisar la aplicacion",
                "asegurarse de que sea confiable",
                "comprobar que sea correcto",
                "validar la informacion",
            )
        ):
            violations.append("analyst_check_too_vague")

    if any(_looks_non_spanish(value) for value in text_values):
        violations.append("natural_language_not_spanish")

    deduped = [value for value in normalized_values if len(value) >= 30]
    if len(deduped) != len(set(deduped)):
        violations.append("duplicated_narrative")

    deterministic = context["deterministic_applicability"]
    deterministic_status = deterministic["evaluation_status"]
    presence = context["product_presence"]
    product_present = bool(
        presence["included_in_product_build"]
        or presence["included_in_runtime_artifact"]
    )
    expected_classification = {
        "applicable": (
            "probable_true_positive" if product_present else "needs_review"
        ),
        "not_applicable": "probable_false_positive",
        "indeterminate": "needs_review",
    }[deterministic_status]
    if content.classification != expected_classification:
        violations.append("classification_contradicts_deterministic_result")

    identity_status = deterministic["identity_evaluation"]["status"]
    identity_text = _normalized_text(content.component_identity_assessment)
    if identity_status in {"exact", "compatible"} and any(
        phrase in identity_text
        for phrase in ("cpe incompatible", "cpes incompatibles", "no coincide con el cpe")
    ):
        violations.append("identity_narrative_contradicts_deterministic_result")

    version_status = deterministic["version_evaluation"]["status"]
    applicability_text = _normalized_text(content.nvd_applicability)
    if version_status in {"within_range", "exact"} and any(
        phrase in applicability_text
        for phrase in (
            "fuera del rango",
            "fuera del intervalo",
            "no esta dentro",
            "no se encuentra dentro",
            "version incompatible",
        )
    ):
        violations.append("version_narrative_contradicts_deterministic_result")
    if version_status == "outside_range" and any(
        phrase in applicability_text
        for phrase in ("dentro del rango", "dentro del intervalo", "version afectada")
    ):
        violations.append("version_narrative_contradicts_deterministic_result")

    fix_claim = context["finding_detection"]["scanner_fix_claim"]
    if not fix_claim["available"] and any(
        phrase in text
        for text in normalized_values
        for phrase in (
            "sin correccion",
            "no existe correccion",
            "no hay correccion",
            "no existe parche",
            "no hay parche",
        )
    ):
        violations.append("unsupported_no_fix_claim")

    quality = context["data_quality"]
    if content.confidence == "high" and (
        quality["component_identity_independence"] != "independent"
        or not quality["nvd_context_complete"]
        or quality["circular_identity_evidence_risk"]
    ):
        violations.append("high_confidence_without_required_evidence")

    return list(dict.fromkeys(violations))


def _corrective_prompt(user_prompt: str, violations: list[str]) -> str:
    issue_list = ", ".join(violations)
    return f"""{user_prompt}

The previous structured response was rejected by deterministic validation for these objective
reasons: {issue_list}. Generate one corrected response. Preserve the computed classification,
write only Spanish natural language, avoid internal identifiers, and make every analyst check
specific and executable."""


def _natural_language_values(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _natural_language_values(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _natural_language_values(item)


def _normalized_text(value: str) -> str:
    decomposed = unicodedata.normalize("NFKD", value)
    without_accents = "".join(
        character for character in decomposed if not unicodedata.combining(character)
    )
    return " ".join(without_accents.lower().split())


def _looks_non_spanish(value: str) -> bool:
    words = {
        word.strip(".,;:()[]{}")
        for word in _normalized_text(value).split()
    }
    english = words & {
        "the",
        "this",
        "that",
        "is",
        "affected",
        "should",
        "must",
        "with",
        "without",
        "component",
        "version",
        "evidence",
        "review",
        "check",
    }
    spanish = words & {
        "el",
        "la",
        "los",
        "las",
        "de",
        "del",
        "que",
        "con",
        "sin",
        "componente",
        "evidencia",
        "revisar",
        "comprobar",
    }
    return len(english) >= 3 and not spanish


def _sum_optional(left: int | None, right: int | None) -> int | None:
    if left is None and right is None:
        return None
    return (left or 0) + (right or 0)
