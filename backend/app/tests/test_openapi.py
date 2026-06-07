from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import app, create_app


def test_openapi_schema_is_disabled_by_default() -> None:
    response = TestClient(app).get("/openapi.json")

    assert response.status_code == 404


def test_openapi_schema_loads_when_explicitly_enabled(monkeypatch) -> None:
    monkeypatch.setattr(
        "app.main.get_settings",
        lambda: Settings(api_docs_enabled=True),
    )
    response = TestClient(create_app()).get("/openapi.json")

    assert response.status_code == 200
    schema = response.json()
    assert schema["info"]["title"] == "DevSecOps Visualization API"
    assert "/api/v1/health" in schema["paths"]
