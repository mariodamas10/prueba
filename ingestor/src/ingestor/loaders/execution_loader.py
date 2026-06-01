from __future__ import annotations

from datetime import datetime
from typing import Optional


def get_or_create_project(
    cursor,
    name: str,
    repo_url: Optional[str],
    language: str,
    platform_type: str,
    description: Optional[str] = None,
) -> str:
    cursor.execute(
        "SELECT id FROM project WHERE name = %s AND repo_url IS NOT DISTINCT FROM %s",
        (name, repo_url),
    )
    row = cursor.fetchone()
    if row:
        return row[0]
    cursor.execute(
        """
        INSERT INTO project (name, repo_url, language, platform_type, description)
        VALUES (%s, %s, %s, %s, %s)
        RETURNING id
        """,
        (name, repo_url, language, platform_type, description),
    )
    return cursor.fetchone()[0]


def create_analysis_execution(
    cursor,
    project_id: str,
    vulnerability_bundle_id: Optional[str],
    execution_type: str,
    pipeline_id: Optional[str],
    build_number: Optional[int],
    source_pipeline_id: Optional[str],
    source_build_number: Optional[int],
    branch: Optional[str],
    commit_sha: Optional[str],
    status: str,
    trigger_type: Optional[str],
    notes: Optional[str],
    started_at: datetime,
) -> str:
    cursor.execute(
        """
        INSERT INTO analysis_execution (
            project_id,
            vulnerability_bundle_id,
            execution_type,
            pipeline_id,
            build_number,
            source_pipeline_id,
            source_build_number,
            branch,
            commit_sha,
            started_at,
            status,
            trigger_type,
            notes
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            project_id,
            vulnerability_bundle_id,
            execution_type,
            pipeline_id,
            build_number,
            source_pipeline_id,
            source_build_number,
            branch,
            commit_sha,
            started_at,
            status,
            trigger_type,
            notes,
        ),
    )
    return cursor.fetchone()[0]


def demote_previous_execution_new_findings(
    cursor,
    project_id: str,
    current_execution_id: str,
) -> None:
    cursor.execute(
        """
        WITH previous_execution AS (
            SELECT id
            FROM analysis_execution
            WHERE project_id = %s
              AND id <> %s
            ORDER BY started_at DESC, id DESC
            LIMIT 1
        )
        UPDATE sca_finding finding
        SET status = 'unreviewed'
        FROM tool_run run, previous_execution previous
        WHERE finding.tool_run_id = run.id
          AND run.execution_id = previous.id
          AND finding.status = 'new'
        """,
        (project_id, current_execution_id),
    )
    cursor.execute(
        """
        WITH previous_execution AS (
            SELECT id
            FROM analysis_execution
            WHERE project_id = %s
              AND id <> %s
            ORDER BY started_at DESC, id DESC
            LIMIT 1
        )
        UPDATE sast_finding finding
        SET status = 'unreviewed'
        FROM tool_run run, previous_execution previous
        WHERE finding.tool_run_id = run.id
          AND run.execution_id = previous.id
          AND finding.status = 'new'
        """,
        (project_id, current_execution_id),
    )
    cursor.execute(
        """
        WITH previous_execution AS (
            SELECT id
            FROM analysis_execution
            WHERE project_id = %s
              AND id <> %s
            ORDER BY started_at DESC, id DESC
            LIMIT 1
        )
        UPDATE secret_finding finding
        SET status = 'unreviewed'
        FROM tool_run run, previous_execution previous
        WHERE finding.tool_run_id = run.id
          AND run.execution_id = previous.id
          AND finding.status = 'new'
        """,
        (project_id, current_execution_id),
    )
    cursor.execute(
        """
        WITH previous_execution AS (
            SELECT id
            FROM analysis_execution
            WHERE project_id = %s
              AND id <> %s
            ORDER BY started_at DESC, id DESC
            LIMIT 1
        )
        UPDATE compliance_finding finding
        SET status = 'unreviewed'
        FROM tool_run run, previous_execution previous
        WHERE finding.tool_run_id = run.id
          AND run.execution_id = previous.id
          AND finding.status = 'new'
        """,
        (project_id, current_execution_id),
    )
    cursor.execute(
        """
        WITH previous_execution AS (
            SELECT id
            FROM analysis_execution
            WHERE project_id = %s
              AND id <> %s
            ORDER BY started_at DESC, id DESC
            LIMIT 1
        )
        UPDATE fuzzing_crash crash
        SET status = 'unreviewed'
        FROM fuzzing_result result, tool_run run, previous_execution previous
        WHERE crash.fuzzing_result_id = result.id
          AND result.tool_run_id = run.id
          AND run.execution_id = previous.id
          AND crash.status = 'new'
        """,
        (project_id, current_execution_id),
    )


def update_analysis_execution_status(
    cursor,
    execution_id: str,
    status: str,
    finished_at: datetime,
    notes: Optional[str],
) -> None:
    cursor.execute(
        """
        UPDATE analysis_execution
        SET status = %s, finished_at = %s, notes = %s
        WHERE id = %s
        """,
        (status, finished_at, notes, execution_id),
    )


def create_tool_run(
    cursor,
    execution_id: str,
    tool_name: str,
    tool_version: str,
    started_at: datetime,
    finished_at: datetime,
    exit_code: Optional[int],
    status: str,
    config_hash: Optional[str],
    command_summary: Optional[str],
) -> str:
    cursor.execute(
        """
        INSERT INTO tool_run (
            execution_id,
            tool_name,
            tool_version,
            started_at,
            finished_at,
            exit_code,
            status,
            config_hash,
            command_summary
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            execution_id,
            tool_name,
            tool_version,
            started_at,
            finished_at,
            exit_code,
            status,
            config_hash,
            command_summary,
        ),
    )
    return cursor.fetchone()[0]
