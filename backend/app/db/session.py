"""Sesiones SQLAlchemy usadas por los endpoints FastAPI."""

from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings


settings = get_settings()

engine = create_engine(
    settings.db_dsn,
    pool_pre_ping=True,
    future=True,
)
SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
    class_=Session,
)


def get_db() -> Generator[Session, None, None]:
    """Inyecta una sesión de base de datos por request.

    Yields:
        Sesión SQLAlchemy configurada con `expire_on_commit=False`.

    Notes:
        El cierre en `finally` evita fugas de conexiones incluso cuando un
        endpoint lanza una excepción HTTP.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
