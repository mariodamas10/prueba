from __future__ import annotations


def insert_compliance_finding(
    cursor,
    tool_run_id: str,
    standard: str,
    rule_id: str,
    rule_name: str,
    message: str,
    severity: str,
    file_path: str,
    start_line: int,
    status: str = "new",
) -> str:
    cursor.execute(
        """
        INSERT INTO compliance_finding (
            tool_run_id,
            standard,
            rule_id,
            rule_name,
            message,
            severity,
            file_path,
            start_line,
            status
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            tool_run_id,
            standard,
            rule_id,
            rule_name,
            message,
            severity,
            file_path,
            start_line,
            status,
        ),
    )
    return cursor.fetchone()[0]
