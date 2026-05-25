from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session
from sqlalchemy.sql import Select

from app.core.errors import EntityNotFoundError
from app.db.models import AnalysisExecution, HardeningResult, ToolRun


class HardeningRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list_results(
        self,
        execution_id: UUID,
        page: int,
        page_size: int,
        binary: str | None = None,
        passed: bool | None = None,
    ) -> tuple[list[dict], int]:
        if self.db.get(AnalysisExecution, execution_id) is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        statement = self._base_statement(execution_id)
        if binary:
            statement = statement.where(HardeningResult.binary_path.ilike(f"%{binary}%"))
        if passed is not None:
            statement = statement.where(HardeningResult.passed == passed)

        total = int(self.db.scalar(select(func.count()).select_from(statement.order_by(None).subquery())) or 0)
        rows = self.db.execute(
            statement
            .order_by(HardeningResult.passed, HardeningResult.binary_path, HardeningResult.id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
        return [self._to_read_model(result, tool_name) for result, tool_name in rows], total

    def get_summary(self, execution_id: UUID) -> dict:
        if self.db.get(AnalysisExecution, execution_id) is None:
            raise EntityNotFoundError("analysis_execution", str(execution_id))

        statement = self._base_statement(execution_id)
        rows = self.db.execute(statement).all()
        results = [result for result, _tool_name in rows]
        total = len(results)
        passed = sum(1 for result in results if result.passed)

        controls = {
            "nx": self._control_summary(total, sum(1 for result in results if result.nx)),
            "pie": self._control_summary(total, sum(1 for result in results if result.pie)),
            "relro_full": self._control_summary(total, sum(1 for result in results if result.relro == "full")),
            "canary": self._control_summary(total, sum(1 for result in results if result.canary)),
            "fortify_source": self._control_summary(
                total,
                sum(1 for result in results if result.fortify_source),
            ),
            "stripped": self._control_summary(total, sum(1 for result in results if result.stripped)),
        }
        score_controls = ["nx", "pie", "relro_full", "canary", "fortify_source"]
        passing_checks = sum(controls[name]["passing"] for name in score_controls)
        score = round((passing_checks / (total * len(score_controls))) * 100) if total else 0

        return {
            "total_binaries": total,
            "passed": passed,
            "failed": total - passed,
            "score": score,
            "controls": controls,
            "tools": sorted({tool_name for _result, tool_name in rows}),
            "architectures": sorted({result.arch for result in results if result.arch}),
        }

    @staticmethod
    def _base_statement(execution_id: UUID) -> Select:
        return (
            select(HardeningResult, ToolRun.tool_name)
            .join(ToolRun, ToolRun.id == HardeningResult.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
        )

    @staticmethod
    def _control_summary(total: int, passing: int) -> dict:
        return {
            "passing": passing,
            "total": total,
            "percent": round((passing / total) * 100) if total else 0,
        }

    @staticmethod
    def _to_read_model(result: HardeningResult, tool_name: str) -> dict:
        return {
            "id": result.id,
            "tool_name": tool_name,
            "binary_path": result.binary_path,
            "arch": result.arch,
            "nx": result.nx,
            "pie": result.pie,
            "relro": result.relro,
            "canary": result.canary,
            "fortify_source": result.fortify_source,
            "stripped": result.stripped,
            "passed": result.passed,
        }
