from uuid import UUID

from app.schemas.common import OrmModel


class FuzzingResultRead(OrmModel):
    id: UUID
    tool_name: str
    harness_name: str
    corpus_count: int
    persistent_corpus_used: bool
    persistent_synced: bool
    execs_total: int
    execs_per_sec: float | None
    coverage_units: int | None
    peak_rss_mb: int | None
    status: str
    crash_count: int


class FuzzingCrashRead(OrmModel):
    id: UUID
    fuzzing_result_id: UUID
    harness_name: str
    tool_name: str
    signal: str | None
    sanitizer: str | None
    crash_type: str
    stacktrace_hash: str | None
    status: str


class FuzzingTrendPoint(OrmModel):
    date: str
    execution_id: UUID
    build_number: int | None
    harnesses: int
    crashes: int
    coverage_units: int
    corpus_count: int
    execs_total: int


class FuzzingSummary(OrmModel):
    total_harnesses: int
    successful_harnesses: int
    failed_harnesses: int
    total_crashes: int
    total_execs: int
    average_execs_per_sec: float | None
    total_corpus: int
    total_coverage_units: int
    peak_rss_mb: int | None
    persistent_synced: int
    tools: list[str]
    status_counts: dict[str, int]
    top_harnesses: list[FuzzingResultRead]
    trend: list[FuzzingTrendPoint]
