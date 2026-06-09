"""Transactional PostgreSQL access for the ingestor."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Generator

import psycopg


class Database:
    """Minimal adapter for executing ingestion operations in transactions."""

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def connect(self):
        """Open a new psycopg 3 connection."""
        return psycopg.connect(self.dsn)

    @contextmanager
    def transaction(self) -> Generator[Any, None, None]:
        """Commit successful work and roll back failed work."""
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
