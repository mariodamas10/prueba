"""Configuración de runtime de la API."""

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Variables de entorno admitidas por el backend.

    Notes:
        `DEVSECOPS_DB_DSN` debe usar explícitamente `postgresql+psycopg://`
        para evitar que SQLAlchemy cargue accidentalmente el driver legacy
        `psycopg2`.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        populate_by_name=True,
    )

    db_dsn: str = Field(
        default="postgresql+psycopg://mdamas:password@localhost:5432/devsecops_prototype",
        validation_alias="DEVSECOPS_DB_DSN",
    )
    api_title: str = Field(default="DevSecOps Visualization API", validation_alias="API_TITLE")
    api_version: str = Field(default="0.1.0", validation_alias="API_VERSION")
    cors_origins: str = Field(default="", validation_alias="CORS_ORIGINS")
    jenkins_base_url: str | None = Field(default=None, validation_alias="JENKINS_BASE_URL")
    jenkins_username: str | None = Field(default=None, validation_alias="JENKINS_USERNAME")
    jenkins_api_token: str | None = Field(default=None, validation_alias="JENKINS_API_TOKEN")
    jenkins_webhook_token: str | None = Field(default=None, validation_alias="JENKINS_WEBHOOK_TOKEN")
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
    gitlab_base_url: str | None = Field(default=None, validation_alias="GITLAB_BASE_URL")
    gitlab_project_id: str | None = Field(default=None, validation_alias="GITLAB_PROJECT_ID")
    gitlab_access_token: str | None = Field(default=None, validation_alias="GITLAB_ACCESS_TOKEN")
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

    @field_validator("db_dsn", mode="before")
    @classmethod
    def validate_psycopg_driver(cls, value: str) -> str:
        """Valida que el DSN use el driver SQLAlchemy de psycopg v3."""
        if not isinstance(value, str):
            raise TypeError("DEVSECOPS_DB_DSN must be a string")
        if value.startswith("postgresql://"):
            raise ValueError(
                "DEVSECOPS_DB_DSN must use the SQLAlchemy psycopg v3 driver prefix: "
                "postgresql+psycopg://..."
            )
        return value

    @field_validator("jenkins_webhook_token", mode="before")
    @classmethod
    def normalize_jenkins_webhook_token(cls, value: str | None) -> str | None:
        if value is None:
            return None
        token = value.strip()
        return token or None

    @field_validator("gitlab_base_url", "gitlab_project_id", "gitlab_access_token", mode="before")
    @classmethod
    def normalize_optional_secret(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @property
    def gitlab_issue_label_list(self) -> list[str]:
        return [label.strip() for label in self.gitlab_issue_labels.split(",") if label.strip()]

    @property
    def cors_origin_list(self) -> list[str]:
        """Devuelve los orígenes CORS como lista limpia."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def jenkins_job_map(self) -> dict[str, str]:
        """Mapea claves funcionales de la UI a nombres reales de jobs Jenkins."""
        jobs = {
            "general": self.jenkins_job_general,
            "monitoring": self.jenkins_job_monitoring,
        }
        return {key: value.strip() for key, value in jobs.items() if value and value.strip()}


@lru_cache
def get_settings() -> Settings:
    """Obtiene configuración cacheada para evitar releer `.env` por request."""
    return Settings()
