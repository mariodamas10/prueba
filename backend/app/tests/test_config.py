import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_settings_accept_psycopg_v3_dsn() -> None:
    settings = Settings(
        db_dsn="postgresql+psycopg://user:pass@localhost:5432/devsecops",
        cors_origins="http://localhost:5173,http://localhost:3000",
    )

    assert settings.db_dsn.startswith("postgresql+psycopg://")
    assert settings.cors_origin_list == ["http://localhost:5173", "http://localhost:3000"]


def test_settings_expose_configured_jenkins_job_map() -> None:
    settings = Settings(
        jenkins_job_general="mosquitto-devsecops-local",
        jenkins_job_monitoring="mosquitto-vulnerability-monitoring",
    )

    assert settings.jenkins_job_map == {
        "general": "mosquitto-devsecops-local",
        "monitoring": "mosquitto-vulnerability-monitoring",
    }


def test_settings_reject_implicit_psycopg2_dsn() -> None:
    with pytest.raises(ValidationError, match="postgresql\\+psycopg://"):
        Settings(db_dsn="postgresql://user:pass@localhost:5432/devsecops")
