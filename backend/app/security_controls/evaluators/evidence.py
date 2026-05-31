from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cached_property
from typing import TypeVar
from uuid import UUID

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session
from sqlalchemy.orm import joinedload

from app.db.models import (
    AnalysisExecution,
    Artifact,
    ComponentSourceEvidence,
    ComplianceFinding,
    FindingTriage,
    FuzzingCrash,
    FuzzingResult,
    HardeningResult,
    ProductComponent,
    SastFinding,
    ScaFinding,
    SecretFinding,
    ToolRun,
)
from app.repositories.cve_monitor_repository import CveMonitorRepository

T = TypeVar("T")


@dataclass(frozen=True)
class FuzzingRunEvidence:
    result: FuzzingResult
    tool_run: ToolRun


class SecurityControlEvidenceStore:
    """Cached read model for one audit evaluation."""

    def __init__(self, db: Session, execution: dict) -> None:
        self.db = db
        self.execution = execution

    @property
    def execution_id(self) -> UUID:
        return self.execution["id"]

    @property
    def project_id(self) -> UUID:
        return self.execution["project_id"]

    @property
    def execution_type(self) -> str:
        return self.execution["execution_type"]

    @property
    def build_number(self) -> int | None:
        return self.execution.get("build_number")

    @property
    def pipeline_id(self) -> str | None:
        return self.execution.get("pipeline_id")

    @property
    def reference_time(self) -> datetime:
        value = self.execution.get("finished_at") or self.execution.get("started_at") or datetime.now(UTC)
        return as_utc(value)

    @cached_property
    def tool_runs(self) -> list[ToolRun]:
        statement = (
            select(ToolRun)
            .where(ToolRun.execution_id == self.execution_id)
            .order_by(ToolRun.started_at, ToolRun.tool_name, ToolRun.id)
        )
        return list(self.db.scalars(statement).all())

    @cached_property
    def artifacts(self) -> list[Artifact]:
        statement = (
            select(Artifact)
            .join(ToolRun, ToolRun.id == Artifact.tool_run_id)
            .where(ToolRun.execution_id == self.execution_id)
            .order_by(Artifact.created_at, Artifact.logical_name, Artifact.id)
        )
        return list(self.db.scalars(statement).all())

    @cached_property
    def sast_findings(self) -> list[SastFinding]:
        return self._findings_for_execution(select(SastFinding).join(ToolRun))

    @cached_property
    def sca_findings(self) -> list[ScaFinding]:
        return self.sca_findings_for_execution(self.execution_id)

    @cached_property
    def monitoring_execution(self) -> AnalysisExecution | None:
        if self.execution_type == "offline_reanalysis":
            return self._execution_by_id(self.execution_id)

        exact_match = self._offline_reanalysis_for_source_execution()
        if exact_match is not None:
            return exact_match
        return self._latest_offline_reanalysis()

    @cached_property
    def monitoring_sca_findings(self) -> list[ScaFinding]:
        if self.monitoring_execution is None:
            return []
        return self.sca_findings_for_execution(self.monitoring_execution.id)

    @cached_property
    def monitoring_visible_sca_findings(self) -> list[ScaFinding]:
        monitor_execution = self.monitoring_execution
        if monitor_execution is None:
            return []
        return CveMonitorRepository(self.db).visible_findings_for_monitor_execution(monitor_execution)

    @property
    def monitoring_reference_time(self) -> datetime:
        execution = self.monitoring_execution
        if execution is None:
            return self.reference_time
        return as_utc(execution.finished_at or execution.started_at)

    @property
    def monitoring_vulnerability_bundle(self) -> object | None:
        execution = self.monitoring_execution
        if execution is None:
            return None
        return execution.vulnerability_bundle

    @cached_property
    def compliance_findings(self) -> list[ComplianceFinding]:
        statement = (
            select(ComplianceFinding)
            .join(ToolRun, ToolRun.id == ComplianceFinding.tool_run_id)
            .where(ToolRun.execution_id == self.execution_id)
        )
        return list(self.db.scalars(statement).all())

    @cached_property
    def secret_findings(self) -> list[SecretFinding]:
        return self._findings_for_execution(select(SecretFinding).join(ToolRun))

    @cached_property
    def fuzzing_evidence(self) -> list[FuzzingRunEvidence]:
        statement = (
            select(FuzzingResult, ToolRun)
            .join(ToolRun, ToolRun.id == FuzzingResult.tool_run_id)
            .where(ToolRun.execution_id == self.execution_id)
            .order_by(FuzzingResult.harness_name, FuzzingResult.id)
        )
        return [
            FuzzingRunEvidence(result=result, tool_run=tool_run)
            for result, tool_run in self.db.execute(statement).all()
        ]

    @cached_property
    def fuzzing_crashes(self) -> list[FuzzingCrash]:
        statement = (
            select(FuzzingCrash)
            .join(FuzzingResult, FuzzingResult.id == FuzzingCrash.fuzzing_result_id)
            .join(ToolRun, ToolRun.id == FuzzingResult.tool_run_id)
            .where(ToolRun.execution_id == self.execution_id)
        )
        return list(self.db.scalars(statement).all())

    @cached_property
    def hardening_results(self) -> list[HardeningResult]:
        statement = (
            select(HardeningResult)
            .join(ToolRun, ToolRun.id == HardeningResult.tool_run_id)
            .where(ToolRun.execution_id == self.execution_id)
            .order_by(HardeningResult.binary_path, HardeningResult.id)
        )
        return list(self.db.scalars(statement).all())

    @cached_property
    def product_components(self) -> list[ProductComponent]:
        statement = select(ProductComponent).where(ProductComponent.execution_id == self.execution_id)
        return list(self.db.scalars(statement).all())

    @cached_property
    def component_source_types(self) -> set[str]:
        statement = (
            select(ComponentSourceEvidence.source_type)
            .join(ProductComponent, ProductComponent.id == ComponentSourceEvidence.product_component_id)
            .where(ProductComponent.execution_id == self.execution_id)
            .distinct()
        )
        return set(self.db.scalars(statement).all())

    @cached_property
    def latest_offline_reanalysis(self) -> AnalysisExecution | None:
        return self._latest_offline_reanalysis(before_or_at=self.reference_time)

    @property
    def vulnerability_bundle(self) -> object | None:
        return self.execution.get("vulnerability_bundle")

    def tool_runs_matching(self, *needles: str) -> list[ToolRun]:
        lowered = tuple(needle.lower() for needle in needles)
        return [
            tool_run
            for tool_run in self.tool_runs
            if any(needle in tool_run.tool_name.lower() for needle in lowered)
        ]

    def successful_tool_runs_matching(self, *needles: str) -> list[ToolRun]:
        return [tool_run for tool_run in self.tool_runs_matching(*needles) if tool_run.status == "success"]

    def first_seen_sast(self, fingerprints: list[str]) -> dict[str, datetime]:
        return self._first_seen_by_fingerprint(SastFinding, fingerprints)

    def first_seen_sca(self, fingerprints: list[str]) -> dict[str, datetime]:
        return self._first_seen_by_fingerprint(ScaFinding, fingerprints)

    def triage_statuses(self, finding_type: str, fingerprints: list[str]) -> dict[str, str]:
        if not fingerprints:
            return {}
        statement = select(FindingTriage).where(
            FindingTriage.project_id == self.project_id,
            FindingTriage.finding_type == finding_type,
            FindingTriage.fingerprint.in_(set(fingerprints)),
        )
        return {triage.fingerprint: triage.status for triage in self.db.scalars(statement).all()}

    def sca_findings_for_execution(self, execution_id: UUID) -> list[ScaFinding]:
        statement = (
            select(ScaFinding)
            .options(joinedload(ScaFinding.vulnerability))
            .join(ToolRun, ToolRun.id == ScaFinding.tool_run_id)
            .where(ToolRun.execution_id == execution_id)
            .order_by(ScaFinding.id)
        )
        return list(self.db.scalars(statement).all())

    def _execution_by_id(self, execution_id: UUID) -> AnalysisExecution | None:
        statement = select(AnalysisExecution).where(AnalysisExecution.id == execution_id)
        return self.db.scalar(statement)

    def _offline_reanalysis_for_source_execution(self) -> AnalysisExecution | None:
        source_filters = []
        if self.build_number is not None:
            source_filters.append(AnalysisExecution.source_build_number == self.build_number)
        if self.pipeline_id:
            source_filters.append(AnalysisExecution.source_pipeline_id == self.pipeline_id)
        if not source_filters:
            return None

        statement = (
            select(AnalysisExecution)
            .where(
                AnalysisExecution.project_id == self.project_id,
                AnalysisExecution.execution_type == "offline_reanalysis",
                *source_filters,
            )
            .order_by(AnalysisExecution.started_at.desc(), AnalysisExecution.id.desc())
            .limit(1)
        )
        return self.db.scalar(statement)

    def _latest_offline_reanalysis(self, before_or_at: datetime | None = None) -> AnalysisExecution | None:
        filters = [
            AnalysisExecution.project_id == self.project_id,
            AnalysisExecution.execution_type == "offline_reanalysis",
        ]
        if before_or_at is not None:
            filters.append(AnalysisExecution.started_at <= before_or_at)
        statement = (
            select(AnalysisExecution)
            .where(*filters)
            .order_by(AnalysisExecution.started_at.desc(), AnalysisExecution.id.desc())
            .limit(1)
        )
        return self.db.scalar(statement)

    def _findings_for_execution(self, statement: Select[tuple[T]]) -> list[T]:
        return list(self.db.scalars(statement.where(ToolRun.execution_id == self.execution_id)).all())

    def _first_seen_by_fingerprint(self, finding_model: type, fingerprints: list[str]) -> dict[str, datetime]:
        if not fingerprints:
            return {}
        statement = (
            select(finding_model.fingerprint, func.min(AnalysisExecution.started_at))
            .join(ToolRun, ToolRun.id == finding_model.tool_run_id)
            .join(AnalysisExecution, AnalysisExecution.id == ToolRun.execution_id)
            .where(
                AnalysisExecution.project_id == self.project_id,
                finding_model.fingerprint.in_(fingerprints),
            )
            .group_by(finding_model.fingerprint)
        )
        return {
            fingerprint: as_utc(first_seen)
            for fingerprint, first_seen in self.db.execute(statement).all()
            if fingerprint and first_seen
        }


def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)
