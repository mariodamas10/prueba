from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Any, Generator

logger = logging.getLogger(__name__)


def _import_driver() -> tuple[str, Any]:
    try:
        import psycopg  # type: ignore

        return "psycopg", psycopg
    except ImportError:
        pass

    try:
        import psycopg2  # type: ignore

        return "psycopg2", psycopg2
    except ImportError as exc:
        raise RuntimeError("psycopg or psycopg2 is required for database access") from exc


class Database:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self.driver_name, self.driver = _import_driver()

    def connect(self):
        return self.driver.connect(self.dsn)

    @contextmanager
    def transaction(self) -> Generator[Any, None, None]:
        conn = self.connect()
        cursor = conn.cursor()
        try:
            yield cursor
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            try:
                cursor.close()
            finally:
                conn.close()
