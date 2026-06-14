from __future__ import annotations

import pytest

from app.domain.cpe23 import (
    CpeCompatibilityStatus,
    compare_cpe23,
    parse_cpe23,
)
from app.domain.versioning import (
    GenericDottedVersionComparator,
    VersionComparisonResult,
    VersionConstraint,
    VersionConstraintStatus,
    evaluate_version_constraint,
)
from app.domain.cpe23 import CpeValueKind


def _parse(value: str):
    parsed = parse_cpe23(value)
    assert parsed is not None
    return parsed


def test_cpe_exact_match() -> None:
    value = "cpe:2.3:a:sqlite:sqlite:3.39.1:*:*:*:*:*:*:*"

    result = compare_cpe23(_parse(value), _parse(value))

    assert result.status == CpeCompatibilityStatus.EXACT


def test_versioned_cpe_is_compatible_with_nvd_version_wildcard() -> None:
    observed = _parse("cpe:2.3:a:sqlite:sqlite:3.39.1:*:*:*:*:*:*:*")
    criteria = _parse("cpe:2.3:a:sqlite:sqlite:*:*:*:*:*:*:*:*")

    result = compare_cpe23(observed, criteria)

    assert result.status == CpeCompatibilityStatus.COMPATIBLE
    assert "nvd_version_wildcard_matches_observed_version" in result.reason_codes


@pytest.mark.parametrize(
    ("criteria", "reason"),
    [
        (
            "cpe:2.3:a:other:sqlite:*:*:*:*:*:*:*:*",
            "cpe_vendor_incompatible",
        ),
        (
            "cpe:2.3:a:sqlite:other:*:*:*:*:*:*:*:*",
            "cpe_product_incompatible",
        ),
    ],
)
def test_cpe_detects_incompatible_identity(criteria: str, reason: str) -> None:
    observed = _parse("cpe:2.3:a:sqlite:sqlite:3.39.1:*:*:*:*:*:*:*")

    result = compare_cpe23(observed, _parse(criteria))

    assert result.status == CpeCompatibilityStatus.INCOMPATIBLE
    assert result.reason_codes == (reason,)


def test_cpe_distinguishes_any_not_applicable_and_escaped_values() -> None:
    observed = _parse(r"cpe:2.3:a:vendor:product\:module:1.0:*:*:*:*:*:*:*")
    wildcard = _parse(r"cpe:2.3:a:*:product\:module:*:*:*:*:*:*:*:*")
    not_applicable = _parse(r"cpe:2.3:a:vendor:-:*:*:*:*:*:*:*:*")

    assert observed.product == "product:module"
    assert compare_cpe23(observed, wildcard).status == CpeCompatibilityStatus.COMPATIBLE
    assert (
        compare_cpe23(observed, not_applicable).status
        == CpeCompatibilityStatus.INCOMPATIBLE
    )


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("3.39.1", "3.50.2", VersionComparisonResult.LESS),
        ("2.3.0", "3.3.26", VersionComparisonResult.LESS),
        ("3.50.2", "3.50.2", VersionComparisonResult.EQUAL),
        ("3.50.10", "3.50.2", VersionComparisonResult.GREATER),
        ("1.2", "1.2.0", VersionComparisonResult.EQUAL),
        ("1:3.0", "3.0", VersionComparisonResult.INDETERMINATE),
        ("3.0-1ubuntu1", "3.0", VersionComparisonResult.INDETERMINATE),
    ],
)
def test_generic_dotted_version_comparison(
    left: str,
    right: str,
    expected: VersionComparisonResult,
) -> None:
    assert GenericDottedVersionComparator().compare(left, right) == expected


@pytest.mark.parametrize(
    ("observed", "field", "boundary", "expected"),
    [
        ("3.50.2", "version_end_excluding", "3.50.2", VersionConstraintStatus.OUTSIDE_RANGE),
        ("3.50.1", "version_end_excluding", "3.50.2", VersionConstraintStatus.WITHIN_RANGE),
        ("3.3.26", "version_end_including", "3.3.26", VersionConstraintStatus.WITHIN_RANGE),
        ("3.3.26", "version_end_excluding", "3.3.26", VersionConstraintStatus.OUTSIDE_RANGE),
        ("3.44.0", "version_start_including", "3.44.0", VersionConstraintStatus.WITHIN_RANGE),
        ("3.44.0", "version_start_excluding", "3.44.0", VersionConstraintStatus.OUTSIDE_RANGE),
    ],
)
def test_version_constraint_boundaries(
    observed: str,
    field: str,
    boundary: str,
    expected: VersionConstraintStatus,
) -> None:
    constraint = VersionConstraint(
        criteria="cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
        criteria_version=None,
        criteria_version_kind=CpeValueKind.ANY,
        **{field: boundary},
    )

    result = evaluate_version_constraint(observed, constraint)

    assert result.status == expected


def test_unsupported_version_format_is_indeterminate() -> None:
    constraint = VersionConstraint(
        criteria="cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
        criteria_version=None,
        criteria_version_kind=CpeValueKind.ANY,
        version_end_excluding="3.50.2",
    )

    result = evaluate_version_constraint("3.50.1-r1", constraint)

    assert result.status == VersionConstraintStatus.INDETERMINATE
