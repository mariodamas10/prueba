def build_finding_delta_metrics(
    *,
    current_fingerprints: set[str],
    previous_fingerprints: set[str],
    historical_fingerprints: set[str],
    reviewed: int = 0,
    false_positive: int = 0,
) -> dict[str, int]:
    return {
        "new": len(current_fingerprints - previous_fingerprints),
        "persistent": len(current_fingerprints & previous_fingerprints),
        "fixed": len(previous_fingerprints - current_fingerprints),
        "reopened": len((current_fingerprints - previous_fingerprints) & historical_fingerprints),
        "reviewed": reviewed,
        "false_positive": false_positive,
    }
