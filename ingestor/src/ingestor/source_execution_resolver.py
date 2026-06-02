from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SourceExecution:
    pipeline_id: str
    build_number: int | None


SOURCE_BY_BUILD_SQL = """
SELECT ae.pipeline_id, ae.build_number
FROM analysis_execution ae
JOIN project p ON p.id = ae.project_id
WHERE p.name = %s
  AND ae.execution_type = 'ci_pipeline'
  AND ae.build_number = %s
ORDER BY ae.started_at DESC, ae.id DESC
LIMIT 1
"""


LATEST_SOURCE_SQL = """
SELECT ae.pipeline_id, ae.build_number
FROM analysis_execution ae
JOIN project p ON p.id = ae.project_id
WHERE p.name = %s
  AND ae.execution_type = 'ci_pipeline'
ORDER BY ae.started_at DESC, ae.id DESC
LIMIT 1
"""


def resolve_source_execution(
    cursor,
    *,
    project_name: str,
    source_build_number: int | None,
) -> SourceExecution | None:
    if source_build_number is not None:
        cursor.execute(SOURCE_BY_BUILD_SQL, (project_name, source_build_number))
        row = cursor.fetchone()
        if row:
            return _row_to_source_execution(row)

    cursor.execute(LATEST_SOURCE_SQL, (project_name,))
    row = cursor.fetchone()
    if row:
        return _row_to_source_execution(row)
    return None


def _row_to_source_execution(row) -> SourceExecution | None:
    pipeline_id = row[0]
    if not pipeline_id:
        return None
    return SourceExecution(pipeline_id=pipeline_id, build_number=row[1])
