from app.integrations.gitlab import GitLabRequestError
from app.services.source_code_evidence_service import (
    _gitlab_error_reason,
    _normalize_repo_path,
    _slice_source,
)


def test_gitlab_error_reason_explains_forbidden_repository_read() -> None:
    reason = _gitlab_error_reason(GitLabRequestError("HTTP 403", status_code=403))

    assert "403" in reason
    assert "Reporter" in reason
    assert "Guest" in reason


def test_gitlab_error_reason_distinguishes_token_and_missing_resource() -> None:
    assert "401" in _gitlab_error_reason(GitLabRequestError("x", status_code=401))
    assert "404" in _gitlab_error_reason(GitLabRequestError("x", status_code=404))
    assert "GitLab" in _gitlab_error_reason(GitLabRequestError("boom", status_code=None))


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


def test_slice_source_reduces_context_to_respect_character_limit() -> None:
    source = "\n".join(f"line {number:02d} content" for number in range(1, 21))

    content, start_line, end_line = _slice_source(
        source,
        start_line=10,
        end_line=10,
        context_lines=8,
        max_chars=70,
    )

    assert content is not None
    assert len(content) <= 70
    assert start_line is not None and start_line < 10
    assert end_line is not None and end_line > 10
    assert "line 10 content" in content


def test_slice_source_rejects_target_lines_larger_than_character_limit() -> None:
    content, start_line, end_line = _slice_source(
        "short\n" + ("x" * 100) + "\nshort",
        start_line=2,
        end_line=2,
        context_lines=1,
        max_chars=20,
    )

    assert content is None
    assert start_line is None
    assert end_line is None


def test_normalize_repo_path_rejects_unsafe_paths() -> None:
    assert _normalize_repo_path("./src/main.c") == "src/main.c"
    assert _normalize_repo_path("../secret.c") is None
    assert _normalize_repo_path("/etc/passwd") is None
