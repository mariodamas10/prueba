from __future__ import annotations

from typing import Optional


def insert_fuzzing_result(
    cursor,
    tool_run_id: str,
    harness_name: str,
    corpus_count: int,
    execs_total: int,
    execs_per_sec: Optional[float],
    coverage_units: Optional[int],
    peak_rss_mb: Optional[int],
    status: str,
    persistent_corpus_used: bool = False,
    persistent_synced: bool = False,
) -> str:
    cursor.execute(
        """
        INSERT INTO fuzzing_result (
            tool_run_id,
            harness_name,
            corpus_count,
            persistent_corpus_used,
            persistent_synced,
            execs_total,
            execs_per_sec,
            coverage_units,
            peak_rss_mb,
            status
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            tool_run_id,
            harness_name,
            corpus_count,
            persistent_corpus_used,
            persistent_synced,
            execs_total,
            execs_per_sec,
            coverage_units,
            peak_rss_mb,
            status,
        ),
    )
    return cursor.fetchone()[0]


def insert_fuzzing_crash(
    cursor,
    fuzzing_result_id: str,
    crash_type: str,
    signal: Optional[str],
    sanitizer: Optional[str],
    stacktrace_hash: Optional[str],
    crash_artifact_id: Optional[str] = None,
    status: str = "new",
) -> str:
    cursor.execute(
        """
        INSERT INTO fuzzing_crash (
            fuzzing_result_id,
            crash_artifact_id,
            signal,
            sanitizer,
            crash_type,
            stacktrace_hash,
            status
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            fuzzing_result_id,
            crash_artifact_id,
            signal,
            sanitizer,
            crash_type,
            stacktrace_hash,
            status,
        ),
    )
    return cursor.fetchone()[0]
