from app.services.source_code_evidence_service import _normalize_repo_path, _slice_source


def test_slice_source_returns_context_around_target_line() -> None:
    source = "\n".join(f"line {line}" for line in range(1, 11))

    content, start_line, end_line = _slice_source(
        source,
        start_line=5,
        end_line=None,
        context_lines=2,
    )

    assert start_line == 3
    assert end_line == 7
    assert content == "line 3\nline 4\nline 5\nline 6\nline 7"


def test_slice_source_rejects_missing_target_line() -> None:
    content, start_line, end_line = _slice_source(
        "line 1\nline 2",
        start_line=5,
        end_line=None,
        context_lines=2,
    )

    assert content is None
    assert start_line is None
    assert end_line is None


def test_normalize_repo_path_rejects_unsafe_paths() -> None:
    assert _normalize_repo_path("./src/main.c") == "src/main.c"
    assert _normalize_repo_path("../secret.c") is None
    assert _normalize_repo_path("/etc/passwd") is None
