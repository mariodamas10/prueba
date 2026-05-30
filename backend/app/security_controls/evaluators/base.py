from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from app.security_controls.catalog import ControlStatus


@dataclass(frozen=True)
class ControlEvaluationResult:
    control_id: str
    status: ControlStatus
    source: str
    rationale: str | None = None


class AutomaticControlEvaluator(Protocol):
    control_id: str

    def evaluate(self) -> ControlEvaluationResult:
        """Evaluate one automatic control from persisted evidence."""
