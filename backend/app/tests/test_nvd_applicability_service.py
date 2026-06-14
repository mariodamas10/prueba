from __future__ import annotations

from app.services.nvd_applicability_service import NvdApplicabilityService


SQLITE_CPE = "cpe:2.3:a:sqlite:sqlite:3.39.1:*:*:*:*:*:*:*"
SQLITE_NVD_CPE = "cpe:2.3:a:sqlite:sqlite:*:*:*:*:*:*:*:*"


def _context(
    configuration: dict,
    *,
    truncated: bool = False,
    retrieval_quality: str = "complete",
) -> dict:
    return {
        "retrieval_quality": retrieval_quality,
        "selection_basis": "component_cpe",
        "configurations": [
            {
                "configuration_index": 0,
                "configuration": configuration,
            }
        ],
        "configurations_truncated": truncated,
        "truncated": truncated,
    }


def _match(
    criteria: str,
    *,
    vulnerable: bool = True,
    **bounds: str,
) -> dict:
    return {
        "vulnerable": vulnerable,
        "criteria": criteria,
        **bounds,
    }


def _or_configuration(*matches: dict, negate: bool = False) -> dict:
    return {
        "operator": "OR",
        "nodes": [
            {
                "operator": "OR",
                "negate": negate,
                "cpeMatch": list(matches),
            }
        ],
    }


def test_sqlite_regression_is_applicable() -> None:
    result = NvdApplicabilityService().evaluate(
        observed_version="3.39.1",
        observed_cpe=SQLITE_CPE,
        scanner_cpes=(SQLITE_CPE,),
        nvd_context=_context(
            _or_configuration(
                _match(
                    SQLITE_NVD_CPE,
                    versionEndExcluding="3.50.2",
                )
            )
        ),
    )

    assert result["identity_evaluation"]["status"] == "compatible"
    assert result["version_evaluation"]["status"] == "within_range"
    assert result["configuration_evaluation"]["status"] == "satisfied"
    assert result["evaluation_status"] == "applicable"


def test_gnutls_regression_is_within_range() -> None:
    result = NvdApplicabilityService().evaluate(
        observed_version="2.3.0",
        observed_cpe="cpe:2.3:a:gnu:gnutls:2.3.0:*:*:*:*:*:*:*",
        nvd_context=_context(
            _or_configuration(
                _match(
                    "cpe:2.3:a:gnu:gnutls:*:*:*:*:*:*:*:*",
                    versionEndExcluding="3.3.26",
                )
            )
        ),
    )

    assert result["version_evaluation"]["status"] == "within_range"
    assert result["evaluation_status"] == "applicable"


def test_or_tree_accepts_one_satisfied_branch() -> None:
    result = NvdApplicabilityService().evaluate(
        observed_version="3.39.1",
        observed_cpe=SQLITE_CPE,
        nvd_context=_context(
            _or_configuration(
                _match("cpe:2.3:a:other:product:*:*:*:*:*:*:*:*"),
                _match(SQLITE_NVD_CPE, versionEndExcluding="3.50.2"),
            )
        ),
    )

    assert result["configuration_evaluation"]["status"] == "satisfied"
    assert result["evaluation_status"] == "applicable"


def test_and_tree_with_unknown_platform_condition_is_indeterminate() -> None:
    configuration = {
        "operator": "AND",
        "nodes": [
            {
                "operator": "OR",
                "cpeMatch": [
                    _match(SQLITE_NVD_CPE, versionEndExcluding="3.50.2")
                ],
            },
            {
                "operator": "OR",
                "cpeMatch": [
                    _match(
                        "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                        vulnerable=False,
                    )
                ],
            },
        ],
    }

    result = NvdApplicabilityService().evaluate(
        observed_version="3.39.1",
        observed_cpe=SQLITE_CPE,
        nvd_context=_context(configuration),
    )

    assert result["configuration_evaluation"]["status"] == "indeterminate"
    assert result["configuration_evaluation"]["unresolved_conditions"]
    assert result["evaluation_status"] == "indeterminate"


def test_negate_is_applied_with_three_valued_logic() -> None:
    result = NvdApplicabilityService().evaluate(
        observed_version="3.39.1",
        observed_cpe=SQLITE_CPE,
        nvd_context=_context(
            _or_configuration(
                _match(SQLITE_NVD_CPE, versionEndExcluding="3.50.2"),
                negate=True,
            )
        ),
    )

    assert result["configuration_evaluation"]["status"] == "not_satisfied"
    assert result["evaluation_status"] == "not_applicable"


def test_truncated_tree_cannot_prove_not_applicable() -> None:
    result = NvdApplicabilityService().evaluate(
        observed_version="3.39.1",
        observed_cpe=SQLITE_CPE,
        scanner_cpes=(SQLITE_CPE,),
        nvd_context=_context(
            _or_configuration(
                _match(SQLITE_NVD_CPE, versionStartIncluding="4.0.0")
            ),
            truncated=True,
            retrieval_quality="partial",
        ),
    )

    assert result["version_evaluation"]["status"] == "outside_range"
    assert result["configuration_evaluation"]["status"] == "indeterminate"
    assert result["evaluation_status"] == "indeterminate"


def test_absent_configurations_are_indeterminate() -> None:
    result = NvdApplicabilityService().evaluate(
        observed_version="3.39.1",
        observed_cpe=SQLITE_CPE,
        nvd_context={
            "retrieval_quality": "not_found",
            "configurations": [],
            "configurations_truncated": False,
        },
    )

    assert result["evaluation_status"] == "indeterminate"


def test_complete_nvd_range_can_disagree_with_scanner_detection() -> None:
    result = NvdApplicabilityService().evaluate(
        observed_version="3.39.1",
        observed_cpe=SQLITE_CPE,
        scanner_cpes=(SQLITE_CPE,),
        nvd_context=_context(
            _or_configuration(
                _match(SQLITE_NVD_CPE, versionStartIncluding="4.0.0")
            )
        ),
    )

    assert result["version_evaluation"]["status"] == "outside_range"
    assert result["evaluation_status"] == "not_applicable"
    assert any("Grype contradice" in item for item in result["limitations"])


def test_component_version_conflicting_with_its_cpe_is_indeterminate() -> None:
    result = NvdApplicabilityService().evaluate(
        observed_version="4.0.0",
        observed_cpe=SQLITE_CPE,
        nvd_context=_context(
            _or_configuration(
                _match(SQLITE_NVD_CPE, versionEndExcluding="5.0.0")
            )
        ),
    )

    assert result["identity_evaluation"]["status"] == "indeterminate"
    assert result["evaluation_status"] == "indeterminate"
    assert any("contradice" in item for item in result["limitations"])


def test_version_can_be_taken_from_concrete_observed_cpe() -> None:
    result = NvdApplicabilityService().evaluate(
        observed_version=None,
        observed_cpe=SQLITE_CPE,
        nvd_context=_context(
            _or_configuration(
                _match(SQLITE_NVD_CPE, versionEndExcluding="3.50.2")
            )
        ),
    )

    assert result["version_evaluation"]["observed_version"] == "3.39.1"
    assert result["version_evaluation"]["status"] == "within_range"
    assert result["evaluation_status"] == "applicable"
