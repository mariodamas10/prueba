from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from ingestor.models import ArtifactSpec, ToolRunPlan
from datetime import datetime, timezone


def _now():
    return datetime.now(timezone.utc)


def test_tool_run_plan_has_run_key():
    plan = ToolRunPlan(
        run_key="coverity/sast",
        tool_name="coverity",
        tool_version="2024.1",
        status="success",
        started_at=_now(),
        finished_at=_now(),
    )
    assert plan.run_key == "coverity/sast"
    assert plan.tool_name == "coverity"


def test_artifact_spec_has_run_key():
    spec = ArtifactSpec(
        run_key="grype/source",
        tool_name="grype",
        artifact_type="json",
        logical_name="sca/grype-source.json",
        path="/results/sca/grype-source.json",
    )
    assert spec.run_key == "grype/source"


def test_two_coverity_runs_produce_distinct_run_keys(fixtures_dir):
    from ingestor.orchestrator import parse_results
    parsed = parse_results(fixtures_dir)
    run_keys = [plan.run_key for plan in parsed.tool_runs]
    # coverity/sast, coverity/compliance/cert, coverity/compliance/misra must be distinct
    assert len(run_keys) == len(set(run_keys)), f"Duplicate run_keys: {run_keys}"


def test_two_grype_runs_produce_distinct_run_keys(fixtures_dir):
    from ingestor.orchestrator import parse_results
    parsed = parse_results(fixtures_dir)
    run_keys = [plan.run_key for plan in parsed.tool_runs]
    assert "grype/source" in run_keys
    assert "grype/vendor" in run_keys
