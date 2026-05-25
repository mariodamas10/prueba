from app.repositories.finding_metrics import build_finding_delta_metrics


def test_finding_delta_metrics_compare_previous_and_current_fingerprints() -> None:
    metrics = build_finding_delta_metrics(
        current_fingerprints={"a", "b", "d"},
        previous_fingerprints={"a", "b", "c"},
        historical_fingerprints={"d", "z"},
        reviewed=2,
        false_positive=1,
    )

    assert metrics == {
        "new": 1,
        "persistent": 2,
        "fixed": 1,
        "reopened": 1,
        "reviewed": 2,
        "false_positive": 1,
    }
