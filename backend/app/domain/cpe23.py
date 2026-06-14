from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


CPE23_ATTRIBUTE_NAMES = (
    "part",
    "vendor",
    "product",
    "version",
    "update",
    "edition",
    "language",
    "sw_edition",
    "target_sw",
    "target_hw",
    "other",
)


class CpeValueKind(StrEnum):
    ANY = "any"
    NOT_APPLICABLE = "not_applicable"
    VALUE = "value"


class CpeCompatibilityStatus(StrEnum):
    EXACT = "exact"
    COMPATIBLE = "compatible"
    INCOMPATIBLE = "incompatible"
    INDETERMINATE = "indeterminate"


@dataclass(frozen=True)
class CpeAttribute:
    raw: str
    value: str | None
    kind: CpeValueKind


@dataclass(frozen=True)
class Cpe23:
    raw: str
    attributes: tuple[CpeAttribute, ...]

    def attribute(self, name: str) -> CpeAttribute:
        return self.attributes[CPE23_ATTRIBUTE_NAMES.index(name)]

    @property
    def part(self) -> str | None:
        return self.attribute("part").value

    @property
    def vendor(self) -> str | None:
        return self.attribute("vendor").value

    @property
    def product(self) -> str | None:
        return self.attribute("product").value

    @property
    def version(self) -> CpeAttribute:
        return self.attribute("version")


@dataclass(frozen=True)
class CpeCompatibility:
    status: CpeCompatibilityStatus
    reason_codes: tuple[str, ...]


def parse_cpe23(value: str | None) -> Cpe23 | None:
    prefix = "cpe:2.3:"
    if not value or not value.startswith(prefix):
        return None
    fields = _split_escaped(value[len(prefix) :])
    if len(fields) != len(CPE23_ATTRIBUTE_NAMES):
        return None
    return Cpe23(
        raw=value,
        attributes=tuple(_parse_attribute(field) for field in fields),
    )


def compare_cpe23(observed: Cpe23, criteria: Cpe23) -> CpeCompatibility:
    """Compare an observed CPE against NVD criteria without flattening version logic."""
    reasons: list[str] = []
    has_wildcard = False
    has_indeterminate = False

    for name in ("part", "vendor", "product"):
        result = _compare_attribute(
            observed.attribute(name),
            criteria.attribute(name),
        )
        if result == CpeCompatibilityStatus.INCOMPATIBLE:
            return CpeCompatibility(
                CpeCompatibilityStatus.INCOMPATIBLE,
                (f"cpe_{name}_incompatible",),
            )
        if result == CpeCompatibilityStatus.INDETERMINATE:
            has_indeterminate = True
            reasons.append(f"observed_{name}_wildcard_cannot_confirm_nvd_value")
        elif result == CpeCompatibilityStatus.COMPATIBLE:
            has_wildcard = True
            reasons.append(f"nvd_{name}_wildcard_matches_observed_value")

    observed_version = observed.version
    criteria_version = criteria.version
    if (
        criteria_version.kind == CpeValueKind.ANY
        and observed_version.kind == CpeValueKind.VALUE
    ):
        has_wildcard = True
        reasons.append("nvd_version_wildcard_matches_observed_version")
    elif (
        observed_version.kind == CpeValueKind.ANY
        and criteria_version.kind == CpeValueKind.VALUE
    ):
        has_indeterminate = True
        reasons.append("observed_version_wildcard_cannot_confirm_nvd_version")

    for name in CPE23_ATTRIBUTE_NAMES[4:]:
        result = _compare_attribute(
            observed.attribute(name),
            criteria.attribute(name),
        )
        if result == CpeCompatibilityStatus.INCOMPATIBLE:
            has_indeterminate = True
            reasons.append(f"cpe_{name}_condition_not_confirmed")
        elif result == CpeCompatibilityStatus.INDETERMINATE:
            has_indeterminate = True
            reasons.append(f"cpe_{name}_condition_indeterminate")
        elif result == CpeCompatibilityStatus.COMPATIBLE:
            has_wildcard = True

    if has_indeterminate:
        return CpeCompatibility(
            CpeCompatibilityStatus.INDETERMINATE,
            tuple(dict.fromkeys(reasons)),
        )
    if has_wildcard or observed.raw != criteria.raw:
        return CpeCompatibility(
            CpeCompatibilityStatus.COMPATIBLE,
            tuple(dict.fromkeys(reasons or ["cpe_values_semantically_compatible"])),
        )
    return CpeCompatibility(
        CpeCompatibilityStatus.EXACT,
        ("cpe_values_exact",),
    )


def _parse_attribute(raw: str) -> CpeAttribute:
    if raw == "*":
        return CpeAttribute(raw=raw, value=None, kind=CpeValueKind.ANY)
    if raw == "-":
        return CpeAttribute(
            raw=raw,
            value=None,
            kind=CpeValueKind.NOT_APPLICABLE,
        )
    return CpeAttribute(
        raw=raw,
        value=_unescape(raw).lower(),
        kind=CpeValueKind.VALUE,
    )


def _compare_attribute(
    observed: CpeAttribute,
    criteria: CpeAttribute,
) -> CpeCompatibilityStatus:
    if observed.kind == criteria.kind:
        if observed.kind != CpeValueKind.VALUE or observed.value == criteria.value:
            return CpeCompatibilityStatus.EXACT
        return CpeCompatibilityStatus.INCOMPATIBLE
    if criteria.kind == CpeValueKind.ANY:
        return CpeCompatibilityStatus.COMPATIBLE
    if observed.kind == CpeValueKind.ANY:
        return CpeCompatibilityStatus.INDETERMINATE
    return CpeCompatibilityStatus.INCOMPATIBLE


def _split_escaped(value: str) -> list[str]:
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for character in value:
        if escaped:
            current.extend(("\\", character))
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(character)
    if escaped:
        current.append("\\")
    fields.append("".join(current))
    return fields


def _unescape(value: str) -> str:
    result: list[str] = []
    escaped = False
    for character in value:
        if escaped:
            result.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        else:
            result.append(character)
    if escaped:
        result.append("\\")
    return "".join(result)
