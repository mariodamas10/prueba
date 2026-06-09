from __future__ import annotations

import pytest

from ingestor.artifact_evidence import build_artifact_evidence


def test_json_artifact_is_stored_as_structured_content(tmp_path):
    path = tmp_path / "report.json"
    path.write_text('{"findings": [{"id": "CWE-190"}]}', encoding="utf-8")

    evidence = build_artifact_evidence(
        path,
        artifact_type="json",
        tool_name="coverity-standard",
    )

    assert evidence == {
        "schema_version": 1,
        "format": "json",
        "media_type": "application/json",
        "content": {"findings": [{"id": "CWE-190"}]},
    }


def test_cyclonedx_artifact_uses_specific_media_type(tmp_path):
    path = tmp_path / "sbom-source.cyclonedx.json"
    path.write_text('{"bomFormat": "CycloneDX"}', encoding="utf-8")

    evidence = build_artifact_evidence(
        path,
        artifact_type="sbom",
        tool_name="syft",
    )

    assert evidence is not None
    assert evidence["format"] == "json"
    assert evidence["media_type"] == "application/vnd.cyclonedx+json"
    assert evidence["content"] == {"bomFormat": "CycloneDX"}


def test_text_artifact_is_stored_as_utf8(tmp_path):
    path = tmp_path / "f50_base_aggregator.csv"
    path.write_text("cve_counter\n15\n", encoding="utf-8")

    evidence = build_artifact_evidence(
        path,
        artifact_type="text_report",
        tool_name="emba",
    )

    assert evidence is not None
    assert evidence["schema_version"] == 1
    assert evidence["format"] == "text"
    assert evidence["media_type"] == "text/csv"
    assert evidence["charset"] == "utf-8"
    assert evidence["content"].splitlines() == ["cve_counter", "15"]


def test_binary_and_compressed_artifacts_are_not_stored(tmp_path):
    binary = tmp_path / "mosquitto"
    binary.write_bytes(b"\x7fELF\x00")
    archive = tmp_path / "rootfs.tar.gz"
    archive.write_bytes(b"compressed")

    assert build_artifact_evidence(binary, artifact_type="binary", tool_name="checksec") is None
    assert (
        build_artifact_evidence(
            archive,
            artifact_type="firmware_archive",
            tool_name="emba",
        )
        is None
    )


@pytest.mark.parametrize(
    ("magic", "offset"),
    [
        (b"\x7fELF", 0),
        (b"MZ", 0),
        (b"PK\x03\x04", 0),
        (b"\x1f\x8b", 0),
        (b"\xfd7zXZ\x00", 0),
        (b"7z\xbc\xaf'\x1c", 0),
        (b"Rar!\x1a\x07\x01\x00", 0),
        (b"\x28\xb5\x2f\xfd", 0),
        (b"%PDF-", 0),
        (b"\x89PNG\r\n\x1a\n", 0),
        (b"ustar", 257),
    ],
)
def test_magic_number_blocks_disguised_binary_or_archive(tmp_path, magic, offset):
    path = tmp_path / "apparently-safe.json"
    payload = bytearray(max(512, offset + len(magic)))
    payload[offset : offset + len(magic)] = magic
    path.write_bytes(payload)

    assert (
        build_artifact_evidence(
            path,
            artifact_type="json",
            tool_name="coverity-standard",
        )
        is None
    )


def test_magic_number_blocks_disguised_binary_with_text_extension(tmp_path):
    path = tmp_path / "run.log"
    path.write_bytes(b"\x7fELF" + b"not-really-a-log")

    assert (
        build_artifact_evidence(
            path,
            artifact_type="log",
            tool_name="libfuzzer",
        )
        is None
    )


def test_gitleaks_values_are_redacted_before_storage(tmp_path):
    path = tmp_path / "gitleaks.json"
    path.write_text(
        '[{"Secret": "real-secret", "Match": "token=real-secret", "RuleID": "api-key"}]',
        encoding="utf-8",
    )

    evidence = build_artifact_evidence(
        path,
        artifact_type="json",
        tool_name="gitleaks",
    )

    assert evidence is not None
    assert evidence["content"][0]["Secret"] == "[REDACTED]"
    assert evidence["content"][0]["Match"] == "[REDACTED]"
    assert evidence["content"][0]["RuleID"] == "api-key"
    assert evidence["redactions"] == ["gitleaks-secret-values"]
