from datetime import timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session
from sqlalchemy.sql import Select

from app.core.errors import EntityNotFoundError
from app.db.models import AnalysisExecution, FuzzingCrash, FuzzingResult, ToolRun


EXEC_RATE_DECIMAL_PLACES = 2
TOP_HARNESS_LIMIT = 5
TREND_WINDOW_DAYS = 30


class FuzzingRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_results(
        self,
        execution_id: UUID,
        page: int,
        page_size: int,
        harness: str | None = None,
        status: str | None = None,
    ) -> tuple[list[dict], int]:
        if self.db.get(AnalysisExecution, execution_id) is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        statement = self._results_statement(execution_id)
        if harness:
            statement = statement.where(FuzzingResult.harness_name.ilike(f"%{harness}%"))
        if status:
            statement = statement.where(FuzzingResult.status == status)

        total = int(self.db.scalar(select(func.count()).select_from(statement.order_by(None).subquery())) or 0)
        rows = self.db.execute(
            statement
            .order_by(FuzzingResult.status != "failed", FuzzingResult.harness_name, FuzzingResult.id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
        return [self._to_result_read_model(result, tool_name, crash_count) for result, tool_name, crash_count in rows], total

    def list_crashes(
        self,
        execution_id: UUID,
        page: int,
        page_size: int,
    ) -> tuple[list[dict], int]:
        if self.db.get(AnalysisExecution, execution_id) is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        statement = (
            select(FuzzingCrash, FuzzingResult.harness_name, ToolRun.tool_name)
            .join(FuzzingResult, FuzzingResult.id == FuzzingCrash.fuzzing_result_id)
            .join(ToolRun, ToolRun.id == FuzzingResult.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
        )
        total = int(self.db.scalar(select(func.count()).select_from(statement.order_by(None).subquery())) or 0)
        rows = self.db.execute(
            statement
            .order_by(FuzzingCrash.status, FuzzingResult.harness_name, FuzzingCrash.id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
        return [self._to_crash_read_model(crash, harness_name, tool_name) for crash, harness_name, tool_name in rows], total

    def get_summary(self, execution_id: UUID) -> dict:
        execution = self.db.get(AnalysisExecution, execution_id)
        if execution is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        rows = self.db.execute(self._results_statement(execution_id)).all()
        results = [self._to_result_read_model(result, tool_name, crash_count) for result, tool_name, crash_count in rows]
        total_harnesses = len(results)
        total_execs = sum(result["execs_total"] for result in results)
        exec_rates = [result["execs_per_sec"] for result in results if result["execs_per_sec"] is not None]
        status_counts: dict[str, int] = {}
        for result in results:
            status_counts[result["status"]] = status_counts.get(result["status"], 0) + 1

        return {
            "total_harnesses": total_harnesses,
            "successful_harnesses": status_counts.get("success", 0),
            "failed_harnesses": total_harnesses - status_counts.get("success", 0),
            "total_crashes": sum(result["crash_count"] for result in results),
            "total_execs": total_execs,
            "average_execs_per_sec": (
                round(sum(exec_rates) / len(exec_rates), EXEC_RATE_DECIMAL_PLACES) if exec_rates else None
            ),
            "total_corpus": sum(result["corpus_count"] for result in results),
            "total_coverage_units": sum(result["coverage_units"] or 0 for result in results),
            "peak_rss_mb": max((result["peak_rss_mb"] or 0 for result in results), default=None),
            "persistent_synced": sum(1 for result in results if result["persistent_synced"]),
            "tools": sorted({result["tool_name"] for result in results}),
            "status_counts": status_counts,
            "top_harnesses": sorted(results, key=lambda result: result["execs_total"], reverse=True)[:TOP_HARNESS_LIMIT],
            "trend": self.trend(execution, TREND_WINDOW_DAYS),
        }

    def trend(self, execution: AnalysisExecution | None, days: int = TREND_WINDOW_DAYS) -> list[dict]:
        if execution is None:
            return []

        executions = self._trend_executions(execution, days)
        if not executions:
            return []

        execution_ids = [item.id for item in executions]
        coverage_by_execution = self._fuzzing_metrics_by_execution(execution_ids)
        return [
            {
                "date": item.started_at.date().isoformat(),
                "execution_id": item.id,
                "build_number": item.build_number,
                **coverage_by_execution.get(
                    item.id,
                    {
                        "harnesses": 0,
                        "crashes": 0,
                        "coverage_units": 0,
                        "corpus_count": 0,
                        "execs_total": 0,
                    },
                ),
            }
            for item in executions
        ]

    @staticmethod
    def _results_statement(execution_id: UUID) -> Select:
        crash_counts = (
            select(
                FuzzingCrash.fuzzing_result_id.label("fuzzing_result_id"),
                func.count(FuzzingCrash.id).label("crash_count"),
            )
            .group_by(FuzzingCrash.fuzzing_result_id)
            .subquery()
        )
        return (
            select(FuzzingResult, ToolRun.tool_name, func.coalesce(crash_counts.c.crash_count, 0))
            .join(ToolRun, ToolRun.id == FuzzingResult.tool_run_id)
            .outerjoin(crash_counts, crash_counts.c.fuzzing_result_id == FuzzingResult.id)
            .where(ToolRun.execution_id == execution_id)
        )

    def _trend_executions(self, execution: AnalysisExecution, days: int) -> list[AnalysisExecution]:
        window_start = execution.started_at - timedelta(days=days)
        filters = [
            AnalysisExecution.project_id == execution.project_id,
            AnalysisExecution.execution_type == "ci_pipeline",
            AnalysisExecution.started_at >= window_start,
            AnalysisExecution.started_at <= execution.started_at,
        ]
        if execution.branch:
            filters.append(AnalysisExecution.branch == execution.branch)
        statement = select(AnalysisExecution).where(*filters).order_by(
            AnalysisExecution.started_at,
            AnalysisExecution.id,
        )
        return list(self.db.scalars(statement).all())

    def _fuzzing_metrics_by_execution(self, execution_ids: list[UUID]) -> dict[UUID, dict]:
        metrics_by_execution = {
            execution_id: {
                "harnesses": 0,
                "crashes": 0,
                "coverage_units": 0,
                "corpus_count": 0,
                "execs_total": 0,
            }
            for execution_id in execution_ids
        }
        if not execution_ids:
            return metrics_by_execution

        crash_counts = (
            select(
                FuzzingCrash.fuzzing_result_id.label("fuzzing_result_id"),
                func.count(FuzzingCrash.id).label("crash_count"),
            )
            .group_by(FuzzingCrash.fuzzing_result_id)
            .subquery()
        )
        statement = (
            select(
                ToolRun.execution_id,
                FuzzingResult.id,
                FuzzingResult.coverage_units,
                FuzzingResult.corpus_count,
                FuzzingResult.execs_total,
                func.coalesce(crash_counts.c.crash_count, 0),
            )
            .join(ToolRun, ToolRun.id == FuzzingResult.tool_run_id)
            .outerjoin(crash_counts, crash_counts.c.fuzzing_result_id == FuzzingResult.id)
            .where(ToolRun.execution_id.in_(execution_ids))
        )
        for (
            execution_id,
            _result_id,
            coverage_units,
            corpus_count,
            execs_total,
            crash_count,
        ) in self.db.execute(statement).all():
            metrics = metrics_by_execution.setdefault(
                execution_id,
                {
                    "harnesses": 0,
                    "crashes": 0,
                    "coverage_units": 0,
                    "corpus_count": 0,
                    "execs_total": 0,
                },
            )
            metrics["harnesses"] += 1
            metrics["crashes"] += int(crash_count)
            metrics["coverage_units"] += coverage_units or 0
            metrics["corpus_count"] += corpus_count
            metrics["execs_total"] += execs_total
        return metrics_by_execution

    @staticmethod
    def _to_result_read_model(result: FuzzingResult, tool_name: str, crash_count: int) -> dict:
        return {
            "id": result.id,
            "tool_name": tool_name,
            "harness_name": result.harness_name,
            "corpus_count": result.corpus_count,
            "persistent_corpus_used": result.persistent_corpus_used,
            "persistent_synced": result.persistent_synced,
            "execs_total": result.execs_total,
            "execs_per_sec": float(result.execs_per_sec) if result.execs_per_sec is not None else None,
            "coverage_units": result.coverage_units,
            "peak_rss_mb": result.peak_rss_mb,
            "status": result.status,
            "crash_count": crash_count,
        }

    @staticmethod
    def _to_crash_read_model(crash: FuzzingCrash, harness_name: str, tool_name: str) -> dict:
        return {
            "id": crash.id,
            "fuzzing_result_id": crash.fuzzing_result_id,
            "harness_name": harness_name,
            "tool_name": tool_name,
            "signal": crash.signal,
            "sanitizer": crash.sanitizer,
            "crash_type": crash.crash_type,
            "stacktrace_hash": crash.stacktrace_hash,
            "status": crash.status,
        }
