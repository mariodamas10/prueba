from __future__ import annotations

from typing import Optional


def insert_firmware_analysis_result(
    cursor,
    tool_run_id: str,
    firmware_artifact_id: str,
    target_type: str,
    modules_executed: Optional[int],
    findings_count: Optional[int],
    cve_binary_tool_used: Optional[bool],
    sbom_generated: Optional[bool],
) -> str:
    cve_binary_tool_used = bool(cve_binary_tool_used)
    sbom_generated = bool(sbom_generated)

    cursor.execute(
        """
        INSERT INTO firmware_analysis_result (
            tool_run_id,
            firmware_artifact_id,
            target_type,
            modules_executed,
            findings_count,
            cve_binary_tool_used,
            sbom_generated
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            tool_run_id,
            firmware_artifact_id,
            target_type,
            modules_executed,
            findings_count,
            cve_binary_tool_used,
            sbom_generated,
        ),
    )
    return cursor.fetchone()[0]
