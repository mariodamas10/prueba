from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import UUID

import pytest

from app.api.v1.endpoints import executions
from app.services.artifact_evidence_service import (
    downloadable_evidence,
    evidence_filename,
    evidence_rule,
    serialize_evidence,
)


def artifact(logical_name: str, artifact_id: int = 1):
    return SimpleNamespace(
        id=UUID(int=artifact_id),
        logical_name=logical_name,
        created_at=datetime(2026, 1, artifact_id, tzinfo=timezone.utc),
    )


def test_sca_catalog_contains_only_principal_evidence():
    artifacts = [
        artifact("sca/grype-source.json", 1),
        artifact("sca/grype-manual-manifest.json", 2),
        artifact("emba/SBOM/EMBA_cyclonedx_vex_sbom.json", 3),
        artifact("sca/sbom-source.cyclonedx.json", 4),
        artifact("sca/owaspdc.json", 5),
        artifact("fuzzing/libfuzzer/exit_code.txt", 6),
    ]

    selected = downloadable_evidence(artifacts, "sca")

    assert [item.logical_name for item, _rule in selected] == [
        "sca/grype-manual-manifest.json",
        "sca/grype-source.json",
        "emba/SBOM/EMBA_cyclonedx_vex_sbom.json",
    ]


def test_catalog_matching_is_case_and_separator_insensitive():
    rule = evidence_rule(r"EMBA\SBOM\EMBA_cyclonedx_sbom.json", "sbom")

    assert rule is not None
    assert rule.label == "EMBA - SBOM CycloneDX"


def test_evidence_filename_does_not_expose_storage_path():
    assert evidence_filename(artifact(r"C:\results\sca\grype-source.json")) == "grype-source.json"


def test_json_evidence_is_pretty_printed_as_utf8():
    body, media_type = serialize_evidence(
        {
            "format": "json",
            "media_type": "application/json",
            "content": {"descripción": "válida"},
        }
    )

    assert body.decode("utf-8") == '{\n  "descripción": "válida"\n}\n'
    assert media_type == "application/json"


def test_invalid_evidence_envelope_is_rejected():
    with pytest.raises(ValueError, match="unsupported artifact evidence envelope"):
        serialize_evidence({"format": "binary", "content": "ignored"})


def test_download_endpoint_rebuilds_attachment_from_jsonb(monkeypatch):
    stored_artifact = artifact("sca/grype-source.json")
    stored_artifact.evidence = {
        "format": "json",
        "media_type": "application/json",
        "content": {"matches": []},
    }

    class Repository:
        def __init__(self, _db):
            pass

        def get_artifact_with_evidence(self, _execution_id, _artifact_id):
            return stored_artifact

    monkeypatch.setattr(executions, "ExecutionRepository", Repository)

    response = executions.download_artifact_evidence(
        execution_id=UUID(int=10),
        artifact_id=stored_artifact.id,
        db=object(),
        technique="sca",
    )

    assert response.body == b'{\n  "matches": []\n}\n'
    assert response.media_type == "application/json"
    assert response.headers["content-disposition"] == 'attachment; filename="grype-source.json"'
