from __future__ import annotations

from ingestor.parsers.cyclonedx import parse_cyclonedx_components


def test_cyclonedx_parser(fixtures_dir):
    path = fixtures_dir / "sca" / "sbom-source.cyclonedx.json"
    components = parse_cyclonedx_components(path, source_type="syft_sbom", tool_name="syft")
    assert len(components) == 1
