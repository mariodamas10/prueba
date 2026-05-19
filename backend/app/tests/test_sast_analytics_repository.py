from app.repositories.sast_analytics_repository import SastAnalyticsRepository


def test_sast_cwe_values_are_normalized_for_global_breakdowns() -> None:
    assert SastAnalyticsRepository._normalize_cwe_values("EXTERNAL/CWE/CWE-120 CWE-787;CWE-20") == [
        "CWE-120",
        "CWE-787",
        "CWE-20",
    ]
    assert SastAnalyticsRepository._normalize_cwe_values(None) == ["Sin CWE"]


def test_sast_file_paths_are_compacted_for_global_breakdowns() -> None:
    assert SastAnalyticsRepository._compact_path("src/lib/handle_publish.c", 2) == ".../lib/handle_publish.c"
    assert SastAnalyticsRepository._compact_path("main.c", 2) == "main.c"
