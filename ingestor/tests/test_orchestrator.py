from __future__ import annotations

import json
import logging
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from ingestor.models import ArtifactSpec, NormalizedComponent, NormalizedScaFinding, ToolRunPlan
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
    assert "grype/manual" in run_keys


def test_sca_finding_product_impact_false_when_component_not_in_product():
    from ingestor.orchestrator import _resolve_product_impact

    component = NormalizedComponent(
        key="purl:pkg:generic/cjson@1.7.14",
        name="cjson",
        version="1.7.14",
        purl="pkg:generic/cjson@1.7.14",
        cpe=None,
        component_role="optional_dependency",
        included_in_product_build=False,
        included_in_runtime_artifact=False,
        confidence=0.6,
        review_status="needs_review",
        notes=None,
    )
    assert _resolve_product_impact(component) is False


def test_sca_fingerprint_is_stable_for_same_component_and_cve():
    from ingestor.execution_persistence import sca_fingerprint

    component = NormalizedComponent(
        key="purl:pkg:generic/openssl@1.1.1k",
        name="openssl",
        version="1.1.1k",
        purl="pkg:generic/openssl@1.1.1k",
        cpe=None,
        component_role="product_dependency",
        included_in_product_build=True,
        included_in_runtime_artifact=True,
        confidence=0.9,
        review_status="auto_accepted",
        notes=None,
    )
    finding = NormalizedScaFinding(
        tool_name="grype",
        component_raw_id="grype:0",
        vulnerability_key="nvd|CVE-2023-0286",
        match_type="exact-direct-match",
        reported_severity="critical",
        detection_phase="sbom",
        fix_available=True,
        fix_versions="3.0.13",
    )

    assert sca_fingerprint(component, finding) == sca_fingerprint(component, finding)
    assert len(sca_fingerprint(component, finding)) == 64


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


def test_firmware_summary_uses_real_emba_csv_logs_format(tmp_path):
    from ingestor.orchestrator import parse_results

    emba_dir = tmp_path / "emba"
    csv_logs_dir = emba_dir / "csv_logs"
    firmware_dir = tmp_path / "firmware"
    csv_logs_dir.mkdir(parents=True)
    firmware_dir.mkdir()

    (csv_logs_dir / "f50_base_aggregator.csv").write_text(
        "\n".join(
            [
                "architecture_verified;x64/EL;NA;NA",
                "files;13;NA;NA",
                "directories;19;NA;NA",
                "cve_counter;15;NA;NA",
                "cve_high;10;3;NA;NA",
                "cve_medium;4;NA;NA",
                "sbom_generated;true;NA;NA",
            ]
        ),
        encoding="utf-8",
    )
    (emba_dir / "f17_cve_bin_tool.txt").write_text("used\n", encoding="utf-8")
    firmware_path = firmware_dir / "mosquitto-rootfs.tar.gz"
    firmware_path.write_bytes(b"")

    parsed = parse_results(tmp_path)

    assert parsed.firmware_summary is not None
    assert parsed.firmware_summary.target_type == "rootfs_tar"
    assert parsed.firmware_summary.findings_count == 15
    assert parsed.firmware_summary.modules_executed is None
    assert parsed.firmware_summary.cve_binary_tool_used is True
    assert parsed.firmware_summary.sbom_generated is True


def test_tool_run_metadata_enriches_detected_tools(tmp_path):
    from ingestor.orchestrator import parse_results

    sast_dir = tmp_path / "sast"
    metadata_dir = tmp_path / "metadata"
    sast_dir.mkdir()
    metadata_dir.mkdir()

    (sast_dir / "codeql.sarif").write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "tool": {"driver": {"rules": []}},
                        "results": [],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (metadata_dir / "tool-runs.json").write_text(
        json.dumps(
            {
                "tool_runs": [
                    {
                        "run_key": "codeql",
                        "tool_name": "codeql",
                        "tool_version": "2.17.8",
                        "status": "success",
                        "started_at": "2026-05-05T09:00:00Z",
                        "finished_at": "2026-05-05T09:02:03Z",
                        "exit_code": 0,
                        "config_hash": "abc123",
                        "command_summary": "codeql database analyze ...",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    parsed = parse_results(tmp_path)
    codeql_run = next(run for run in parsed.tool_runs if run.run_key == "codeql")

    assert codeql_run.tool_version == "2.17.8"
    assert codeql_run.exit_code == 0
    assert codeql_run.config_hash == "abc123"
    assert codeql_run.command_summary == "codeql database analyze ..."


def test_tool_run_metadata_can_be_loaded_from_snapshot_parent(tmp_path):
    from ingestor.orchestrator import parse_results

    snapshot_dir = tmp_path / "44"
    results_dir = snapshot_dir / "raw" / "results"
    metadata_dir = snapshot_dir / "metadata"
    sast_dir = results_dir / "sast"
    sast_dir.mkdir(parents=True)
    metadata_dir.mkdir()

    (sast_dir / "codeql.sarif").write_text(
        json.dumps({"runs": [{"tool": {"driver": {"rules": []}}, "results": []}]}),
        encoding="utf-8",
    )
    (metadata_dir / "tool-runs.json").write_text(
        json.dumps(
            [
                {
                    "runKey": "codeql",
                    "toolVersion": "2.17.8",
                    "exitCode": 0,
                }
            ]
        ),
        encoding="utf-8",
    )

    parsed = parse_results(results_dir)
    codeql_run = next(run for run in parsed.tool_runs if run.run_key == "codeql")

    assert codeql_run.tool_version == "2.17.8"
    assert codeql_run.exit_code == 0


def test_fuzzing_tool_run_command_summary_includes_detected_sanitizers(tmp_path):
    from ingestor.orchestrator import parse_results

    harness_dir = tmp_path / "fuzzing" / "libfuzzer" / "fuzz_packet_parser"
    harness_dir.mkdir(parents=True)
    (harness_dir / "metadata.txt").write_text(
        "corpus_count: 2\n"
        "execs_total: 1000\n"
        "execs_per_sec: 100\n"
        "sanitizers=address,undefined\n",
        encoding="utf-8",
    )
    (harness_dir / "run.log").write_text("Done 1000 runs in 10 second(s)\n", encoding="utf-8")
    (harness_dir / "exit_code.txt").write_text("0", encoding="utf-8")

    parsed = parse_results(tmp_path)
    libfuzzer_run = next(run for run in parsed.tool_runs if run.run_key == "libfuzzer")

    assert libfuzzer_run.command_summary == "libfuzzer; sanitizers=address,undefined"


def test_fuzzing_tool_run_command_summary_accepts_runtime_sanitizer_options(tmp_path):
    from ingestor.orchestrator import parse_results

    harness_dir = tmp_path / "fuzzing" / "libfuzzer" / "fuzz_packet_parser"
    harness_dir.mkdir(parents=True)
    (harness_dir / "metadata.txt").write_text("corpus_count: 2\n", encoding="utf-8")
    (harness_dir / "run.log").write_text(
        "ASAN_OPTIONS:     abort_on_error=1:symbolize=1:detect_leaks=0\n"
        "UBSAN_OPTIONS:    print_stacktrace=1:halt_on_error=1\n"
        "Done 1000 runs in 10 second(s)\n",
        encoding="utf-8",
    )
    (harness_dir / "exit_code.txt").write_text("0", encoding="utf-8")

    parsed = parse_results(tmp_path)
    libfuzzer_run = next(run for run in parsed.tool_runs if run.run_key == "libfuzzer")

    assert libfuzzer_run.command_summary == "libfuzzer; sanitizers=address,undefined"


def test_coverity_sast_uses_source_root_for_relative_evidence(tmp_path):
    from ingestor.orchestrator import parse_results

    source_root = tmp_path / "workspace@2"
    source_file = source_root / "src" / "main.c"
    source_file.parent.mkdir(parents=True)
    source_file.write_text(
        "\n".join(f"line {line}" for line in range(1, 30)),
        encoding="utf-8",
    )

    sast_dir = tmp_path / "results" / "sast"
    sast_dir.mkdir(parents=True)
    (sast_dir / "coverity-standard.json").write_text(
        json.dumps(
            {
                "issues": [
                    {
                        "checkerName": "USE_AFTER_FREE",
                        "checkerProperties": {"impact": "High"},
                        "mainEventFilePathname": str(source_file),
                        "mainEventLineNumber": 12,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    parsed = parse_results(tmp_path / "results", source_root=source_root)

    finding = parsed.sast_findings[0]
    location = finding.locations[0]
    assert location.file_path == "src/main.c"


def test_coverity_host_jenkins_paths_are_repository_relative_with_container_source_root(tmp_path):
    from ingestor.orchestrator import parse_results

    results_dir = tmp_path / "results"
    sast_dir = results_dir / "sast"
    compliance_dir = results_dir / "compliance"
    sast_dir.mkdir(parents=True)
    compliance_dir.mkdir(parents=True)
    host_path = "/var/lib/jenkins/workspace/mosquitto-devsecops-local/lib/socks_mosq.c"

    payload = {
        "issues": [
            {
                "checkerName": "RESOURCE_LEAK",
                "checkerProperties": {"impact": "Medium"},
                "mainEventFilePathname": host_path,
                "mainEventLineNumber": 88,
            }
        ]
    }
    (sast_dir / "coverity-standard.json").write_text(json.dumps(payload), encoding="utf-8")
    (compliance_dir / "coverity-cert.json").write_text(json.dumps(payload), encoding="utf-8")

    parsed = parse_results(results_dir, source_root=tmp_path / "workspace")

    assert parsed.sast_findings[0].locations[0].file_path == "lib/socks_mosq.c"
    assert parsed.compliance_findings[0].file_path == "lib/socks_mosq.c"


def test_grype_emba_monitoring_result_is_parsed_as_firmware(tmp_path):
    from ingestor.orchestrator import parse_results

    sca_dir = tmp_path / "sca"
    sca_dir.mkdir()
    (sca_dir / "grype-emba.json").write_text(
        json.dumps(
            {
                "matches": [
                    {
                        "vulnerability": {
                            "id": "CVE-2024-0001",
                            "severity": "High",
                            "description": "Firmware CVE",
                        },
                        "artifact": {
                            "id": "pkg:deb/debian/openssl@3.0.0",
                            "name": "openssl",
                            "version": "3.0.0",
                            "purl": "pkg:deb/debian/openssl@3.0.0",
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    parsed = parse_results(tmp_path, execution_type="offline_reanalysis")

    assert any(run.run_key == "grype/emba" for run in parsed.tool_runs)
    assert len(parsed.sca_findings) == 1
    assert parsed.sca_findings[0].detection_phase == "firmware"
    assert parsed.sca_findings[0].run_key == "grype/emba"


def test_ci_pipeline_ignores_grype_emba_when_present(tmp_path, caplog):
    from ingestor.orchestrator import parse_results

    sca_dir = tmp_path / "sca"
    sca_dir.mkdir()
    (sca_dir / "grype-emba.json").write_text(
        json.dumps(
            {
                "matches": [
                    {
                        "vulnerability": {"id": "CVE-2024-0001", "severity": "High"},
                        "artifact": {"name": "openssl", "version": "3.0.0"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    with caplog.at_level(logging.INFO):
        parsed = parse_results(tmp_path, execution_type="ci_pipeline")

    assert not any(run.run_key == "grype/emba" for run in parsed.tool_runs)
    assert not parsed.sca_findings
    assert "Ignoring Grype EMBA JSON outside offline reanalysis" in caplog.text


def test_ci_pipeline_does_not_warn_when_grype_emba_is_absent(tmp_path, caplog):
    from ingestor.orchestrator import parse_results

    emba_sbom_dir = tmp_path / "emba" / "SBOM"
    emba_sbom_dir.mkdir(parents=True)
    (emba_sbom_dir / "EMBA_cyclonedx_sbom.json").write_text(
        json.dumps({"bomFormat": "CycloneDX", "components": []}),
        encoding="utf-8",
    )

    with caplog.at_level(logging.INFO):
        parse_results(tmp_path, execution_type="ci_pipeline")

    assert "Missing Grype EMBA JSON" not in caplog.text


def test_offline_reanalysis_warns_when_emba_sbom_exists_without_grype_emba(tmp_path, caplog):
    from ingestor.orchestrator import parse_results

    emba_sbom_dir = tmp_path / "emba" / "SBOM"
    emba_sbom_dir.mkdir(parents=True)
    (emba_sbom_dir / "EMBA_cyclonedx_sbom.json").write_text(
        json.dumps({"bomFormat": "CycloneDX", "components": []}),
        encoding="utf-8",
    )

    with caplog.at_level(logging.WARNING):
        parse_results(tmp_path, execution_type="offline_reanalysis")

    assert "Missing Grype EMBA JSON for offline reanalysis" in caplog.text


def _write_bundle_manifest(path: Path, bundle_name: str = "vuln-intel-bundle-20260501T075803Z") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "bundle_name": bundle_name,
                "generated_at_utc": "2026-05-01T07:58:03Z",
                "source_host_label": "frontier-host",
                "status": "active",
                "nvd_context_path": (
                    "/opt/devsecops-lab/imports/"
                    "vuln-intel-bundle-20260501T075803Z/nvd/nvd-context.sqlite"
                ),
                "nvd": {
                    "context_index_sha256": "b" * 64,
                },
                "contents": [
                    {
                        "name": "grype-db",
                        "sha256": "a" * 64,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )


def test_resolve_bundle_from_ci_results_sca_manifest(tmp_path, monkeypatch):
    import ingestor.orchestrator as orchestrator

    monkeypatch.setattr(orchestrator, "LEGACY_BUNDLE_MANIFEST_PATHS", [])
    results_dir = tmp_path / "results"
    results_dir.mkdir()
    _write_bundle_manifest(results_dir / "sca" / "current-bundle-manifest.json")

    spec = orchestrator._resolve_vulnerability_bundle(results_dir)

    assert spec is not None
    assert spec.bundle_name == "vuln-intel-bundle-20260501T075803Z"
    assert spec.bundle_version == "20260501T075803Z"
    assert spec.source_host_label == "frontier-host"
    assert spec.nvd_context_path.endswith("/nvd/nvd-context.sqlite")
    assert spec.nvd_context_sha256 == "b" * 64


def test_resolve_bundle_from_offline_snapshot_metadata(tmp_path, monkeypatch):
    import ingestor.orchestrator as orchestrator

    monkeypatch.setattr(orchestrator, "LEGACY_BUNDLE_MANIFEST_PATHS", [])
    results_dir = tmp_path / "monitoring" / "mosquitto" / "runs" / "17" / "etl" / "44" / "raw" / "results"
    results_dir.mkdir(parents=True)
    _write_bundle_manifest(
        tmp_path
        / "monitoring"
        / "mosquitto"
        / "runs"
        / "17"
        / "etl"
        / "44"
        / "metadata"
        / "current-bundle-manifest.json"
    )

    spec = orchestrator._resolve_vulnerability_bundle(results_dir)

    assert spec is not None
    assert spec.bundle_name == "vuln-intel-bundle-20260501T075803Z"


def test_resolve_bundle_from_monitoring_run_metadata(tmp_path, monkeypatch):
    import ingestor.orchestrator as orchestrator

    monkeypatch.setattr(orchestrator, "LEGACY_BUNDLE_MANIFEST_PATHS", [])
    results_dir = tmp_path / "monitoring" / "mosquitto" / "runs" / "17" / "etl" / "44" / "raw" / "results"
    results_dir.mkdir(parents=True)
    _write_bundle_manifest(
        tmp_path
        / "monitoring"
        / "mosquitto"
        / "runs"
        / "17"
        / "metadata"
        / "current-bundle-manifest.json"
    )

    spec = orchestrator._resolve_vulnerability_bundle(results_dir)

    assert spec is not None
    assert spec.bundle_name == "vuln-intel-bundle-20260501T075803Z"


def test_resolve_bundle_prefers_enriched_parent_metadata(tmp_path, monkeypatch):
    import ingestor.orchestrator as orchestrator

    monkeypatch.setattr(orchestrator, "LEGACY_BUNDLE_MANIFEST_PATHS", [])
    results_dir = tmp_path / "monitoring" / "mosquitto" / "runs" / "17" / "etl" / "44" / "raw" / "results"
    results_dir.mkdir(parents=True)
    _write_bundle_manifest(results_dir / "sca" / "current-bundle-manifest.json")

    enriched_path = (
        tmp_path
        / "monitoring"
        / "mosquitto"
        / "runs"
        / "17"
        / "etl"
        / "44"
        / "metadata"
        / "current-bundle-manifest.json"
    )
    enriched_path.parent.mkdir(parents=True, exist_ok=True)
    enriched_path.write_text(
        json.dumps(
            {
                "bundle_name": "vuln-intel-bundle-20260501T075803Z",
                "bundle_version": "20260501T075803Z",
                "generated_at_utc": "2026-05-01T07:58:03Z",
                "source_host_label": "frontier-host",
                "contents": {"grype_db": True},
                "imported_at_utc": "2026-05-05T16:48:15Z",
                "valid_until": "2026-05-31T07:58:03Z",
                "sha256": "d" * 64,
                "signature_verified": True,
                "status": "active",
                "import_method": "manual_transfer_via_windows_exchange",
                "metadata_path": "/opt/devsecops-lab/imports/current-bundle-manifest.json",
                "notes": "Imported by import-vuln-bundle.sh",
            }
        ),
        encoding="utf-8",
    )

    spec = orchestrator._resolve_vulnerability_bundle(results_dir)

    assert spec is not None
    assert spec.imported_at is not None
    assert spec.valid_until is not None
    assert spec.import_method == "manual_transfer_via_windows_exchange"
    assert spec.notes == "Imported by import-vuln-bundle.sh"
    assert spec.metadata_path == "/opt/devsecops-lab/imports/current-bundle-manifest.json"


def test_resolve_bundle_absent_returns_none(tmp_path, monkeypatch):
    import ingestor.orchestrator as orchestrator

    monkeypatch.setattr(orchestrator, "LEGACY_BUNDLE_MANIFEST_PATHS", [])
    results_dir = tmp_path / "results"
    results_dir.mkdir()

    assert orchestrator._resolve_vulnerability_bundle(results_dir) is None


def test_ingest_firmware_summary_does_not_shadow_ingest_summary(tmp_path, monkeypatch):
    from ingestor.config import IngestConfig
    import ingestor.orchestrator as orchestrator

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

    class FakeDatabase:
        @contextmanager
        def transaction(self):
            yield object()

    inserted_firmware: dict[str, object] = {}

    monkeypatch.setattr(orchestrator, "Database", lambda dsn: FakeDatabase())
    monkeypatch.setattr(orchestrator, "_resolve_vulnerability_bundle", lambda results_dir: None)
    monkeypatch.setattr(orchestrator, "get_or_create_project", lambda *args, **kwargs: "project-id")
    monkeypatch.setattr(orchestrator, "create_analysis_execution", lambda *args, **kwargs: "execution-id")
    monkeypatch.setattr(orchestrator, "create_tool_run", lambda *args, **kwargs: "tool-run-id")
    registered_artifacts: list[dict[str, object]] = []

    def fake_register_artifact(*args, **kwargs):
        registered_artifacts.append(kwargs)
        return f"artifact-{kwargs['logical_name']}"

    monkeypatch.setattr(orchestrator, "register_artifact", fake_register_artifact)
    monkeypatch.setattr(orchestrator, "update_analysis_execution_status", lambda *args, **kwargs: None)
    monkeypatch.setattr(orchestrator, "demote_previous_execution_new_findings", lambda *args, **kwargs: None)

    def fake_insert_firmware_analysis_result(*args, **kwargs):
        inserted_firmware.update(kwargs)
        return "firmware-result-id"

    monkeypatch.setattr(
        orchestrator,
        "insert_firmware_analysis_result",
        fake_insert_firmware_analysis_result,
    )

    summary = orchestrator.ingest(
        IngestConfig(
            results_dir=tmp_path,
            source_root=None,
            dsn="postgresql://example",
            project_name="test-project",
            repo_url=None,
            branch=None,
            commit_sha=None,
            pipeline_id="pipeline-id",
            build_number=44,
            execution_type="manual_probe",
            trigger_type="manual",
        )
    )

    assert summary.firmware_summary_detected == 1
    assert summary.artifacts_detected == 2
    assert inserted_firmware["target_type"] == "rootfs_tar"
    f50_artifact = next(
        artifact
        for artifact in registered_artifacts
        if artifact["artifact_type"] == "text_report"
    )
    firmware_artifact = next(
        artifact
        for artifact in registered_artifacts
        if artifact["artifact_type"] == "firmware_archive"
    )
    assert f50_artifact["evidence"]["content"].splitlines() == ["cve_counter", "15"]
    assert firmware_artifact["evidence"] is None
