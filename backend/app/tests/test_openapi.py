from fastapi.testclient import TestClient

from app.main import app


def test_openapi_schema_loads() -> None:
    client = TestClient(app)

    response = client.get("/openapi.json")

    assert response.status_code == 200
    schema = response.json()
    assert schema["info"]["title"] == "DevSecOps Visualization API"
    assert "/api/v1/health" in schema["paths"]
