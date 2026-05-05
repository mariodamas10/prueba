from __future__ import annotations

from typing import Optional


def register_artifact(
    cursor,
    tool_run_id: str,
    artifact_type: str,
    logical_name: str,
    storage_uri: str,
    sha256: Optional[str],
    size_bytes: Optional[int],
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
            retention_policy
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            tool_run_id,
            artifact_type,
            logical_name,
            storage_uri,
            sha256,
            size_bytes,
            retention_policy,
        ),
    )
    return cursor.fetchone()[0]
