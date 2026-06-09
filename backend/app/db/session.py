"""SQLAlchemy sessions used by FastAPI endpoints."""

from collections.abc import Generator
from functools import lru_cache

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings


@lru_cache
def _session_factory() -> sessionmaker[Session]:
    engine = create_engine(
        get_settings().database_url,
        pool_pre_ping=True,
        future=True,
    )
    return sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
        class_=Session,
    )


def SessionLocal() -> Session:
    """Create a database session lazily after configuration is available."""
    return _session_factory()()


def get_db() -> Generator[Session, None, None]:
    """Inject one database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
