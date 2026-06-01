from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from app.security_controls.catalog import ControlStatus


@dataclass(frozen=True)
class ControlEvaluationEvidence:
    label: str
    value: str
    detail: str | None = None


@dataclass(frozen=True)
class ControlEvaluationResult:
    control_id: str
    status: ControlStatus
    source: str
    rationale: str | None = None
    evidence: tuple[ControlEvaluationEvidence, ...] = ()

    def with_context(
        self,
        *,
        rationale_suffix: str | None = None,
        evidence: tuple[ControlEvaluationEvidence, ...] = (),
    ) -> ControlEvaluationResult:
        rationale = self.rationale
        if rationale_suffix:
            rationale = f"{rationale} {rationale_suffix}" if rationale else rationale_suffix
        return ControlEvaluationResult(
            control_id=self.control_id,
            status=self.status,
            source=self.source,
            rationale=rationale,
            evidence=(*self.evidence, *evidence),
        )


class ComputedControlEvaluator(Protocol):
    control_id: str

    def evaluate(self) -> ControlEvaluationResult:
        """Evaluate one automatic or semiautomatic control from persisted evidence."""
