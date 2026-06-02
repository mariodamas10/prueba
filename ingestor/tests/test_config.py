from pathlib import Path

import pytest

from ingestor.config import IngestConfig


def test_offline_reanalysis_cannot_use_itself_as_source_pipeline(tmp_path: Path) -> None:
    config = IngestConfig(
        results_dir=tmp_path,
        source_root=None,
        dsn="postgresql://example",
        project_name="mosquitto-proyecto-base",
        repo_url=None,
        branch=None,
        commit_sha=None,
        pipeline_id="mosquitto-vulnerability-monitoring",
        build_number=35,
        execution_type="offline_reanalysis",
        trigger_type="scheduled",
        source_pipeline_id="mosquitto-vulnerability-monitoring",
        source_build_number=76,
    )

    with pytest.raises(ValueError, match="original CI pipeline"):
        config.validate()
