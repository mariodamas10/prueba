from __future__ import annotations

from ingestor.parsers.cyclonedx import parse_cyclonedx_components
from ingestor.parsers.cyclonedx_vex import parse_cyclonedx_vex
from ingestor.parsers.emba import parse_f50_aggregator


def test_emba_sbom_no_vulns(fixtures_dir):
    path = fixtures_dir / "emba" / "SBOM" / "EMBA_cyclonedx_sbom.json"
    components = parse_cyclonedx_components(path, source_type="emba_sbom", tool_name="emba")
    assert components


def test_emba_plain_sbom_does_not_generate_findings_when_vulnerabilities_empty(fixtures_dir):
    path = fixtures_dir / "emba" / "SBOM" / "EMBA_cyclonedx_sbom.json"
    components, vulnerabilities, findings = parse_cyclonedx_vex(path)
    assert components
    assert vulnerabilities == []
    assert findings == []


def test_emba_f50_no_modules(fixtures_dir):
    path = fixtures_dir / "emba" / "f50_base_aggregator.csv"
    summary = parse_f50_aggregator(path)
    assert summary is not None
    assert summary.modules_executed is None


def test_emba_f50_semicolon_key_value_csv(tmp_path):
    path = tmp_path / "f50_base_aggregator.csv"
    path.write_text(
        "\n".join(
            [
                "architecture_verified;x64/EL;NA;NA",
                "files;13;NA;NA",
                "directories;19;NA;NA",
                "cve_counter;15;NA;NA",
                "cve_high;10;3;NA;NA",
                "cve_medium;4;NA;NA",
                "exploits;3;NA;NA",
            ]
        ),
        encoding="utf-8",
    )

    summary = parse_f50_aggregator(path)

    assert summary is not None
    assert summary.findings_count == 15
    assert summary.modules_executed is None
    assert summary.cve_binary_tool_used is None
    assert summary.sbom_generated is None


def test_emba_f50_text_strips_ansi_and_detects_cve_count_and_sbom(tmp_path):
    path = tmp_path / "f50_base_aggregator.txt"
    path.write_text(
        "\x1b[32mIdentified 15 CVE entries\x1b[0m\n"
        "SBOM including 42 software components\n",
        encoding="utf-8",
    )

    summary = parse_f50_aggregator(path)

    assert summary is not None
    assert summary.findings_count == 15
    assert summary.modules_executed is None
    assert summary.sbom_generated is True
