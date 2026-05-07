from __future__ import annotations


def insert_hardening_result(
    cursor,
    tool_run_id: str,
    artifact_id: str,
    binary_path: str,
    arch: str,
    nx: bool,
    pie: bool,
    relro: str,
    canary: bool,
    fortify_source: bool,
    stripped: bool,
    passed: bool,
) -> str:
    cursor.execute(
        """
        INSERT INTO hardening_result (
            tool_run_id,
            artifact_id,
            binary_path,
            arch,
            nx,
            pie,
            relro,
            canary,
            fortify_source,
            stripped,
            passed
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            tool_run_id,
            artifact_id,
            binary_path,
            arch,
            nx,
            pie,
            relro,
            canary,
            fortify_source,
            stripped,
            passed,
        ),
    )
    return cursor.fetchone()[0]
