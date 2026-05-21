from __future__ import annotations

from typing import Optional


def insert_sast_finding(
    cursor,
    tool_run_id: str,
    rule_id: str,
    rule_name: str,
    message: str,
    severity: str,
    security_severity: Optional[float],
    precision: Optional[str],
    category: Optional[str],
    cwe_ids: Optional[str],
    fingerprint: Optional[str],
    fingerprint_algorithm: Optional[str],
    status: str = "new",
) -> str:
    cursor.execute(
        """
        INSERT INTO sast_finding (
            tool_run_id,
            rule_id,
            rule_name,
            message,
            severity,
            security_severity,
            precision,
            category,
            cwe_ids,
            fingerprint,
            fingerprint_algorithm,
            status
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            tool_run_id,
            rule_id,
            rule_name,
            message,
            severity,
            security_severity,
            precision,
            category,
            cwe_ids,
            fingerprint,
            fingerprint_algorithm,
            status,
        ),
    )
    return cursor.fetchone()[0]


def insert_sast_location(
    cursor,
    finding_id: str,
    file_path: str,
    start_line: int,
    end_line: Optional[int],
    start_column: Optional[int],
    end_column: Optional[int],
    function_name: Optional[str],
    message: Optional[str],
    snippet: Optional[str],
    snippet_start_line: Optional[int],
    snippet_end_line: Optional[int],
) -> str:
    cursor.execute(
        """
        INSERT INTO sast_finding_location (
            finding_id,
            file_path,
            start_line,
            end_line,
            start_column,
            end_column,
            function_name,
            message,
            snippet,
            snippet_start_line,
            snippet_end_line
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            finding_id,
            file_path,
            start_line,
            end_line,
            start_column,
            end_column,
            function_name,
            message,
            snippet,
            snippet_start_line,
            snippet_end_line,
        ),
    )
    return cursor.fetchone()[0]
