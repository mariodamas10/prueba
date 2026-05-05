from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from ingestor.models import ArtifactSpec, NormalizedComponent, ToolRunPlan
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


def test_sca_finding_product_impact_false_for_fixture():
    from ingestor.orchestrator import _resolve_product_impact

    component = NormalizedComponent(
        key="purl:pkg:generic/cjson@1.7.14",
        name="cjson",
        version="1.7.14",
        purl="pkg:generic/cjson@1.7.14",
        cpe=None,
        component_role="sca_validation_fixture",
        included_in_product_build=True,
        included_in_runtime_artifact=True,
        confidence=0.6,
        review_status="needs_review",
        notes=None,
    )
    assert _resolve_product_impact(component) is False


def test_firmware_artifact_registered(tmp_path):
    from ingestor.orchestrator import parse_results

    emba_dir = tmp_path / "emba"
    firmware_dir = tmp_path / "firmware"
    emba_dir.mkdir()
    firmware_dir.mkdir()

    (emba_dir / "f50_base_aggregator.csv").write_text(
        "cve_counter\n15\n",
        encoding="utf-8",
    )
    firmware_path = firmware_dir / "mosquitto-rootfs.tar.gz"
    firmware_path.write_bytes(b"")

    parsed = parse_results(tmp_path)
    assert parsed.firmware_summary is not None
    assert parsed.firmware_summary.target_type == "rootfs_tar"
    assert any(
        artifact.path == str(firmware_path) and artifact.artifact_type == "firmware_archive"
        for artifact in parsed.artifacts
    )
