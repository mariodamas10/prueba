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


class ComputedControlEvaluator(Protocol):
    control_id: str

    def evaluate(self) -> ControlEvaluationResult:
        """Evaluate one automatic or semiautomatic control from persisted evidence."""
