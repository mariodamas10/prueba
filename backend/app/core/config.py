from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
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

    @field_validator("db_dsn", mode="before")
    @classmethod
    def validate_psycopg_driver(cls, value: str) -> str:
        if not isinstance(value, str):
            raise TypeError("DEVSECOPS_DB_DSN must be a string")
        if value.startswith("postgresql://"):
            raise ValueError(
                "DEVSECOPS_DB_DSN must use the SQLAlchemy psycopg v3 driver prefix: "
                "postgresql+psycopg://..."
            )
        return value

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
