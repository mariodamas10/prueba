from collections.abc import Generator

from fastapi.testclient import TestClient

from app.db.session import get_db
from app.main import app


class _ScalarResult:
    def scalar_one(self) -> int:
        return 1


class _FakeSession:
    def execute(self, _statement: object) -> _ScalarResult:
        return _ScalarResult()


def _override_get_db() -> Generator[_FakeSession, None, None]:
    yield _FakeSession()


def test_healthcheck_reports_database_reachable() -> None:
    app.dependency_overrides[get_db] = _override_get_db
    try:
        client = TestClient(app)
        response = client.get("/api/v1/health")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "database": "reachable",
        "api_version": "0.1.0",
    }
