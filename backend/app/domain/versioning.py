from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from app.domain.cpe23 import CpeValueKind


_DOTTED_NUMERIC_VERSION = re.compile(r"^\d+(?:\.\d+)*$")


class VersionComparisonResult(StrEnum):
    LESS = "less"
    EQUAL = "equal"
    GREATER = "greater"
    INDETERMINATE = "indeterminate"


class VersionConstraintStatus(StrEnum):
    WITHIN_RANGE = "within_range"
    OUTSIDE_RANGE = "outside_range"
    EXACT = "exact"
    INDETERMINATE = "indeterminate"


class VersionComparator(Protocol):
    scheme: str

    def compare(self, left: str, right: str) -> VersionComparisonResult: ...


@dataclass(frozen=True)
class VersionConstraint:
    criteria: str
    criteria_version: str | None
    criteria_version_kind: CpeValueKind
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None


@dataclass(frozen=True)
class VersionConstraintEvaluation:
    status: VersionConstraintStatus
    comparison_scheme: str
    reason_codes: tuple[str, ...]


class GenericDottedVersionComparator:
    """Comparator for plain numeric dotted versions only.

    It intentionally rejects epochs, distribution revisions, prerelease labels,
    build metadata and other ecosystem-specific syntax.
    """

    scheme = "generic_dotted"

    def compare(self, left: str, right: str) -> VersionComparisonResult:
        left_parts = _numeric_parts(left)
        right_parts = _numeric_parts(right)
        if left_parts is None or right_parts is None:
            return VersionComparisonResult.INDETERMINATE
        width = max(len(left_parts), len(right_parts))
        padded_left = left_parts + (0,) * (width - len(left_parts))
        padded_right = right_parts + (0,) * (width - len(right_parts))
        if padded_left < padded_right:
            return VersionComparisonResult.LESS
        if padded_left > padded_right:
            return VersionComparisonResult.GREATER
        return VersionComparisonResult.EQUAL


def evaluate_version_constraint(
    observed_version: str | None,
    constraint: VersionConstraint,
    *,
    comparator: VersionComparator | None = None,
) -> VersionConstraintEvaluation:
    comparator = comparator or GenericDottedVersionComparator()
    if not observed_version:
        return VersionConstraintEvaluation(
            VersionConstraintStatus.INDETERMINATE,
            comparator.scheme,
            ("observed_version_missing",),
        )

    bounds = (
        ("version_start_including", constraint.version_start_including, "start_including"),
        ("version_start_excluding", constraint.version_start_excluding, "start_excluding"),
        ("version_end_including", constraint.version_end_including, "end_including"),
        ("version_end_excluding", constraint.version_end_excluding, "end_excluding"),
    )
    active_bounds = [(field, value, kind) for field, value, kind in bounds if value]

    if active_bounds:
        for field, boundary, kind in active_bounds:
            comparison = comparator.compare(observed_version, boundary)
            if comparison == VersionComparisonResult.INDETERMINATE:
                return VersionConstraintEvaluation(
                    VersionConstraintStatus.INDETERMINATE,
                    comparator.scheme,
                    (f"{field}_not_comparable",),
                )
            if kind == "start_including" and comparison == VersionComparisonResult.LESS:
                return _outside(comparator.scheme, "version_below_inclusive_start")
            if kind == "start_excluding" and comparison in {
                VersionComparisonResult.LESS,
                VersionComparisonResult.EQUAL,
            }:
                return _outside(comparator.scheme, "version_not_above_exclusive_start")
            if kind == "end_including" and comparison == VersionComparisonResult.GREATER:
                return _outside(comparator.scheme, "version_above_inclusive_end")
            if kind == "end_excluding" and comparison in {
                VersionComparisonResult.EQUAL,
                VersionComparisonResult.GREATER,
            }:
                return _outside(comparator.scheme, "version_not_below_exclusive_end")
        return VersionConstraintEvaluation(
            VersionConstraintStatus.WITHIN_RANGE,
            comparator.scheme,
            ("observed_version_within_nvd_bounds",),
        )

    if constraint.criteria_version_kind == CpeValueKind.ANY:
        return VersionConstraintEvaluation(
            VersionConstraintStatus.WITHIN_RANGE,
            comparator.scheme,
            ("nvd_criteria_applies_to_any_version",),
        )
    if constraint.criteria_version_kind == CpeValueKind.NOT_APPLICABLE:
        return VersionConstraintEvaluation(
            VersionConstraintStatus.INDETERMINATE,
            comparator.scheme,
            ("nvd_version_not_applicable",),
        )
    if not constraint.criteria_version:
        return VersionConstraintEvaluation(
            VersionConstraintStatus.INDETERMINATE,
            comparator.scheme,
            ("nvd_criteria_version_missing",),
        )

    comparison = comparator.compare(observed_version, constraint.criteria_version)
    if comparison == VersionComparisonResult.INDETERMINATE:
        if observed_version.lower() == constraint.criteria_version.lower():
            return VersionConstraintEvaluation(
                VersionConstraintStatus.EXACT,
                "exact_text",
                ("observed_version_equals_nvd_criteria_version",),
            )
        return VersionConstraintEvaluation(
            VersionConstraintStatus.INDETERMINATE,
            comparator.scheme,
            ("exact_version_not_comparable",),
        )
    if comparison == VersionComparisonResult.EQUAL:
        return VersionConstraintEvaluation(
            VersionConstraintStatus.EXACT,
            comparator.scheme,
            ("observed_version_equals_nvd_criteria_version",),
        )
    return _outside(comparator.scheme, "observed_version_differs_from_exact_nvd_version")


def _outside(scheme: str, reason: str) -> VersionConstraintEvaluation:
    return VersionConstraintEvaluation(
        VersionConstraintStatus.OUTSIDE_RANGE,
        scheme,
        (reason,),
    )


def _numeric_parts(value: str) -> tuple[int, ...] | None:
    if not _DOTTED_NUMERIC_VERSION.fullmatch(value.strip()):
        return None
    return tuple(int(part) for part in value.strip().split("."))
