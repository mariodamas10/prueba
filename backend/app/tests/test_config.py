import pytest
from sqlalchemy import URL

from app.core.config import Settings


def test_settings_expose_configured_jenkins_job_map() -> None:
    settings = Settings(
        jenkins_job_general="mosquitto-devsecops-local",
        jenkins_job_monitoring="mosquitto-vulnerability-monitoring",
    )

    assert settings.jenkins_job_map == {
        "general": "mosquitto-devsecops-local",
        "monitoring": "mosquitto-vulnerability-monitoring",
    }


def test_settings_require_database_password_file() -> None:
    with pytest.raises(ValueError, match="DEVSECOPS_DB_PASSWORD_FILE is required"):
        Settings().database_url


def test_settings_build_database_url_from_password_file(tmp_path) -> None:
    password_file = tmp_path / "database-password"
    password_file.write_text("p@ss:/word\n", encoding="utf-8")

    settings = Settings(
        db_host="postgres",
        db_port=5432,
        db_name="cipherbit",
        db_user="cipherbit_backend",
        db_password_file=password_file,
    )

    assert settings.database_url == URL.create(
        drivername="postgresql+psycopg",
        username="cipherbit_backend",
        password="p@ss:/word",
        host="postgres",
        port=5432,
        database="cipherbit",
    )


def test_settings_read_tokens_from_secret_files(tmp_path) -> None:
    api_token_file = tmp_path / "jenkins-api-token"
    webhook_token_file = tmp_path / "jenkins-webhook-token"
    gitlab_token_file = tmp_path / "gitlab-token"
    api_token_file.write_text("api-token\n", encoding="utf-8")
    webhook_token_file.write_text("webhook-token\n", encoding="utf-8")
    gitlab_token_file.write_text("gitlab-token\n", encoding="utf-8")

    settings = Settings(
        jenkins_api_token_file=api_token_file,
        jenkins_webhook_token_file=webhook_token_file,
        gitlab_access_token_file=gitlab_token_file,
    )

    assert settings.jenkins_api_token_value == "api-token"
    assert settings.jenkins_webhook_token_value == "webhook-token"
    assert settings.gitlab_access_token_value == "gitlab-token"


def test_settings_require_complete_gitlab_configuration_when_enabled(tmp_path) -> None:
    token_file = tmp_path / "gitlab-token"
    token_file.write_text("token\n", encoding="utf-8")

    with pytest.raises(ValueError, match="GITLAB_PROJECT_ID"):
        Settings(
            gitlab_enabled=True,
            gitlab_base_url="https://gitlab.internal",
            gitlab_access_token_file=token_file,
        )


def test_settings_accept_complete_gitlab_configuration(tmp_path) -> None:
    token_file = tmp_path / "gitlab-token"
    token_file.write_text("token\n", encoding="utf-8")

    settings = Settings(
        gitlab_enabled=True,
        gitlab_base_url="https://gitlab.internal",
        gitlab_project_id="group/project",
        gitlab_access_token_file=token_file,
    )

    assert settings.gitlab_enabled is True
    assert settings.gitlab_access_token_value == "token"


def test_settings_require_ollama_configuration_when_ai_is_enabled() -> None:
    with pytest.raises(ValueError, match="OLLAMA_BASE_URL"):
        Settings(ai_enabled=True, ollama_model="qwen2.5-coder:3b")


def test_settings_accept_local_ollama_configuration() -> None:
    settings = Settings(
        ai_enabled=True,
        ollama_base_url="http://ollama:11434",
        ollama_model="qwen2.5-coder:3b",
    )

    assert settings.ai_enabled is True
    assert settings.ollama_model == "qwen2.5-coder:3b"
