from __future__ import annotations

from typing import Any, Optional

from psycopg.types.json import Jsonb


def register_artifact(
    cursor,
    tool_run_id: str,
    artifact_type: str,
    logical_name: str,
    storage_uri: str,
    sha256: Optional[str],
    size_bytes: Optional[int],
    evidence: Optional[dict[str, Any]],
    retention_policy: str = "default",
) -> str:
    cursor.execute(
        """
        INSERT INTO artifact (
            tool_run_id,
            artifact_type,
            logical_name,
            storage_uri,
            sha256,
            size_bytes,
            evidence,
            retention_policy
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            tool_run_id,
            artifact_type,
            logical_name,
            storage_uri,
            sha256,
            size_bytes,
            Jsonb(evidence) if evidence is not None else None,
            retention_policy,
        ),
    )
    return cursor.fetchone()[0]
