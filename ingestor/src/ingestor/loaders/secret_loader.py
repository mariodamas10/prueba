from __future__ import annotations

from typing import Optional


def insert_secret_finding(
    cursor,
    tool_run_id: str,
    detector: str,
    rule_id: str,
    description: Optional[str],
    file_path: str,
    start_line: int,
    end_line: Optional[int],
    fingerprint: Optional[str],
    fingerprint_algorithm: Optional[str],
    status: str = "new",
) -> str:
    cursor.execute(
        """
        INSERT INTO secret_finding (
            tool_run_id,
            detector,
            rule_id,
            description,
            file_path,
            start_line,
            end_line,
            fingerprint,
            fingerprint_algorithm,
            status
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            tool_run_id,
            detector,
            rule_id,
            description,
            file_path,
            start_line,
            end_line,
            fingerprint,
            fingerprint_algorithm,
            status,
        ),
    )
    return cursor.fetchone()[0]
