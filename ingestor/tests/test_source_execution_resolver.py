from pathlib import Path

import pytest

from ingestor.config import IngestConfig
from ingestor.orchestrator import _resolve_offline_source_config
from ingestor.source_execution_resolver import LATEST_SOURCE_SQL, SOURCE_BY_BUILD_SQL, resolve_source_execution


class FakeCursor:
    def __init__(self, rows):
        self.rows = list(rows)
        self.calls = []

    def execute(self, query, params):
        self.calls.append((query, params))

    def fetchone(self):
        return self.rows.pop(0)


def test_resolve_source_execution_prefers_matching_ci_build() -> None:
    cursor = FakeCursor([("mosquitto-ci", 76)])

    source = resolve_source_execution(
        cursor,
        project_name="mosquitto-proyecto-base",
        source_build_number=76,
    )

    assert source is not None
    assert source.pipeline_id == "mosquitto-ci"
    assert source.build_number == 76
    assert cursor.calls == [(SOURCE_BY_BUILD_SQL, ("mosquitto-proyecto-base", 76))]


def test_resolve_source_execution_falls_back_to_latest_ci() -> None:
    cursor = FakeCursor([None, ("mosquitto-ci", 75)])

    source = resolve_source_execution(
        cursor,
        project_name="mosquitto-proyecto-base",
        source_build_number=76,
    )

    assert source is not None
    assert source.pipeline_id == "mosquitto-ci"
    assert source.build_number == 75
    assert cursor.calls == [
        (SOURCE_BY_BUILD_SQL, ("mosquitto-proyecto-base", 76)),
        (LATEST_SOURCE_SQL, ("mosquitto-proyecto-base",)),
    ]


def test_offline_reanalysis_config_resolves_missing_source_pipeline(tmp_path: Path) -> None:
    cursor = FakeCursor([("mosquitto-ci", 76)])
    config = IngestConfig(
        results_dir=tmp_path,
        source_root=None,
        dsn="postgresql://example",
        project_name="mosquitto-proyecto-base",
        repo_url=None,
        branch=None,
        commit_sha=None,
        pipeline_id="mosquitto-vulnerability-monitoring",
        build_number=38,
        execution_type="offline_reanalysis",
        trigger_type="scheduled",
        source_build_number=76,
    )

    resolved = _resolve_offline_source_config(cursor, config)

    assert resolved.source_pipeline_id == "mosquitto-ci"
    assert resolved.source_build_number == 76


def test_offline_reanalysis_config_requires_resolvable_source(tmp_path: Path) -> None:
    cursor = FakeCursor([None, None])
    config = IngestConfig(
        results_dir=tmp_path,
        source_root=None,
        dsn="postgresql://example",
        project_name="mosquitto-proyecto-base",
        repo_url=None,
        branch=None,
        commit_sha=None,
        pipeline_id="mosquitto-vulnerability-monitoring",
        build_number=38,
        execution_type="offline_reanalysis",
        trigger_type="scheduled",
        source_build_number=76,
    )

    with pytest.raises(ValueError, match="could not be resolved"):
        _resolve_offline_source_config(cursor, config)
