"""Pruebas del manejo de errores HTTP del cliente GitLab."""

import io
import json

import pytest

from app.integrations import gitlab
from app.integrations.gitlab import GitLabClient, GitLabRequestError


def _http_error(status: int, body: object) -> gitlab.HTTPError:
    payload = body if isinstance(body, str) else json.dumps(body)
    return gitlab.HTTPError(
        url="https://gitlab.example.com",
        code=status,
        msg="error",
        hdrs={},
        fp=io.BytesIO(payload.encode("utf-8")),
    )


def _client() -> GitLabClient:
    return GitLabClient(
        base_url="https://gitlab.example.com",
        project_id="group/project",
        access_token="token",
        max_retries=0,
    )


def test_request_propagates_status_code_and_message(monkeypatch: pytest.MonkeyPatch) -> None:
    def _raise(*_args, **_kwargs):
        raise _http_error(403, {"message": "403 Forbidden"})

    monkeypatch.setattr(gitlab, "urlopen", _raise)

    with pytest.raises(GitLabRequestError) as excinfo:
        _client().get_repository_file_text(file_path="src/main.c", ref="abc123")

    assert excinfo.value.status_code == 403
    assert "403 Forbidden" in str(excinfo.value)


def test_error_detail_handles_non_json_body() -> None:
    detail = gitlab._error_detail(_http_error(403, "forbidden"))
    assert detail == ": forbidden"


def test_error_detail_is_empty_for_empty_body() -> None:
    assert gitlab._error_detail(_http_error(403, "")) == ""
