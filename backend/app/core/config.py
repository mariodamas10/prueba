"""Runtime configuration for the API."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL


class Settings(BaseSettings):
    """Environment variables accepted by the backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        populate_by_name=True,
    )

    db_host: str = Field(default="postgres", validation_alias="DEVSECOPS_DB_HOST")
    db_port: int = Field(default=5432, ge=1, le=65535, validation_alias="DEVSECOPS_DB_PORT")
    db_name: str = Field(default="cipherbit", validation_alias="DEVSECOPS_DB_NAME")
    db_user: str = Field(default="cipherbit_backend", validation_alias="DEVSECOPS_DB_USER")
    db_password_file: Path | None = Field(
        default=None,
        validation_alias="DEVSECOPS_DB_PASSWORD_FILE",
    )
    api_title: str = Field(default="DevSecOps Visualization API", validation_alias="API_TITLE")
    api_version: str = Field(default="0.1.0", validation_alias="API_VERSION")
    api_docs_enabled: bool = Field(default=False, validation_alias="API_DOCS_ENABLED")
    jenkins_base_url: str | None = Field(default=None, validation_alias="JENKINS_BASE_URL")
    jenkins_username: str | None = Field(default=None, validation_alias="JENKINS_USERNAME")
    jenkins_api_token_file: Path | None = Field(
        default=None,
        validation_alias="JENKINS_API_TOKEN_FILE",
    )
    jenkins_webhook_token_file: Path | None = Field(
        default=None,
        validation_alias="JENKINS_WEBHOOK_TOKEN_FILE",
    )
    jenkins_request_timeout_seconds: float = Field(
        default=15.0,
        gt=0,
        validation_alias="JENKINS_REQUEST_TIMEOUT_SECONDS",
    )
    jenkins_job_general: str | None = Field(default=None, validation_alias="JENKINS_JOB_GENERAL")
    jenkins_job_monitoring: str | None = Field(
        default=None,
        validation_alias="JENKINS_JOB_MONITORING",
    )
    gitlab_enabled: bool = Field(default=False, validation_alias="GITLAB_ENABLED")
    gitlab_base_url: str | None = Field(default=None, validation_alias="GITLAB_BASE_URL")
    gitlab_project_id: str | None = Field(default=None, validation_alias="GITLAB_PROJECT_ID")
    gitlab_access_token_file: Path | None = Field(
        default=None,
        validation_alias="GITLAB_ACCESS_TOKEN_FILE",
    )
    gitlab_issue_labels: str = Field(
        default="devsecops",
        validation_alias="GITLAB_ISSUE_LABELS",
    )
    gitlab_issue_due_days: int = Field(
        default=7,
        ge=1,
        validation_alias="GITLAB_ISSUE_DUE_DAYS",
    )
    gitlab_source_context_lines: int = Field(
        default=8,
        ge=0,
        le=100,
        validation_alias="GITLAB_SOURCE_CONTEXT_LINES",
    )
    ai_enabled: bool = Field(default=False, validation_alias="AI_ENABLED")
    ollama_base_url: str | None = Field(default=None, validation_alias="OLLAMA_BASE_URL")
    ollama_model: str | None = Field(default=None, validation_alias="OLLAMA_MODEL")
    ollama_request_timeout_seconds: float = Field(
        default=180.0,
        gt=0,
        le=600,
        validation_alias="OLLAMA_REQUEST_TIMEOUT_SECONDS",
    )
    ollama_keep_alive: str = Field(default="2m", validation_alias="OLLAMA_KEEP_ALIVE")
    ai_prompt_version: str = Field(
        default="sast-cpp-v4",
        validation_alias="AI_PROMPT_VERSION",
    )
    ai_triage_prompt_version: str = Field(
        default="sca-nvd-v4",
        validation_alias="AI_TRIAGE_PROMPT_VERSION",
    )
    ai_max_source_chars: int = Field(
        default=12000,
        ge=1000,
        le=50000,
        validation_alias="AI_MAX_SOURCE_CHARS",
    )
    ai_max_source_file_bytes: int = Field(
        default=2_000_000,
        ge=100_000,
        le=10_000_000,
        validation_alias="AI_MAX_SOURCE_FILE_BYTES",
    )
    ai_max_output_tokens: int = Field(
        default=700,
        ge=100,
        le=4000,
        validation_alias="AI_MAX_OUTPUT_TOKENS",
    )
    ai_context_window: int = Field(
        default=8192,
        ge=2048,
        le=32768,
        validation_alias="AI_CONTEXT_WINDOW",
    )
    nvd_context_root: Path = Field(
        default=Path("/opt/devsecops-lab/imports"),
        validation_alias="NVD_CONTEXT_ROOT",
    )
    ai_nvd_max_configurations: int = Field(
        default=4,
        ge=1,
        le=20,
        validation_alias="AI_NVD_MAX_CONFIGURATIONS",
    )
    ai_nvd_max_context_chars: int = Field(
        default=8000,
        ge=2000,
        le=100000,
        validation_alias="AI_NVD_MAX_CONTEXT_CHARS",
    )

    @field_validator("gitlab_base_url", "gitlab_project_id", "ollama_base_url", "ollama_model", mode="before")
    @classmethod
    def normalize_optional_value(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @model_validator(mode="after")
    def validate_gitlab_configuration(self) -> "Settings":
        if self.gitlab_enabled:
            missing = []
            if not self.gitlab_base_url:
                missing.append("GITLAB_BASE_URL")
            if not self.gitlab_project_id:
                missing.append("GITLAB_PROJECT_ID")
            if self.gitlab_access_token_file is None:
                missing.append("GITLAB_ACCESS_TOKEN_FILE")
            if missing:
                raise ValueError(
                    "GitLab integration is enabled but required settings are missing: "
                    + ", ".join(missing)
                )

            if not self.gitlab_base_url.startswith(("https://", "http://")):
                raise ValueError("GITLAB_BASE_URL must start with https:// or http://")
            _read_secret(self.gitlab_access_token_file, "GITLAB_ACCESS_TOKEN_FILE")
        self._validate_ai_configuration()
        return self

    def _validate_ai_configuration(self) -> None:
        if not self.ai_enabled:
            return
        if not self.ollama_base_url:
            raise ValueError("OLLAMA_BASE_URL is required when AI_ENABLED=true")
        if not self.ollama_model:
            raise ValueError("OLLAMA_MODEL is required when AI_ENABLED=true")
        if not self.ollama_base_url.startswith(("https://", "http://")):
            raise ValueError("OLLAMA_BASE_URL must start with https:// or http://")

    @property
    def gitlab_issue_label_list(self) -> list[str]:
        return [label.strip() for label in self.gitlab_issue_labels.split(",") if label.strip()]

    @property
    def jenkins_job_map(self) -> dict[str, str]:
        jobs = {
            "general": self.jenkins_job_general,
            "monitoring": self.jenkins_job_monitoring,
        }
        return {key: value.strip() for key, value in jobs.items() if value and value.strip()}

    @property
    def database_url(self) -> URL:
        if self.db_password_file is None:
            raise ValueError("DEVSECOPS_DB_PASSWORD_FILE is required")

        return URL.create(
            drivername="postgresql+psycopg",
            username=self.db_user,
            password=_read_secret(self.db_password_file, "DEVSECOPS_DB_PASSWORD_FILE"),
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
        )

    @property
    def jenkins_api_token_value(self) -> str | None:
        if self.jenkins_api_token_file is None:
            return None
        return _read_secret(self.jenkins_api_token_file, "JENKINS_API_TOKEN_FILE")

    @property
    def jenkins_webhook_token_value(self) -> str | None:
        if self.jenkins_webhook_token_file is None:
            return None
        return _read_secret(self.jenkins_webhook_token_file, "JENKINS_WEBHOOK_TOKEN_FILE")

    @property
    def gitlab_access_token_value(self) -> str | None:
        if self.gitlab_access_token_file is None:
            return None
        return _read_secret(self.gitlab_access_token_file, "GITLAB_ACCESS_TOKEN_FILE")


def _read_secret(path: Path, setting_name: str) -> str:
    value = path.read_text(encoding="utf-8").strip()
    if not value:
        raise ValueError(f"{setting_name} points to an empty file")
    return value


@lru_cache
def get_settings() -> Settings:
    """Return cached settings so secret files are not read per request."""
    return Settings()
