from __future__ import annotations

import json

from ingestor.parsers.cyclonedx import parse_cyclonedx_components


def test_cyclonedx_parser(fixtures_dir):
    path = fixtures_dir / "sca" / "sbom-source.cyclonedx.json"
    components = parse_cyclonedx_components(path, source_type="syft_sbom", tool_name="syft")
    assert len(components) == 1


def test_cyclonedx_preserves_component_roles(tmp_path):
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "components": [
            {
                "bom-ref": "pkg:generic/cjson@1.7.14",
                "name": "cJSON",
                "version": "1.7.14",
                "purl": "pkg:generic/cjson@1.7.14",
                "properties": [
                    {"name": "devsecops:component-role", "value": "sca_validation_fixture"},
                    {"name": "devsecops:included-in-product-build", "value": "false"},
                    {"name": "devsecops:included-in-runtime-artifact", "value": "false"},
                    {"name": "devsecops:confidence", "value": "0.55"},
                ],
            }
        ],
    }
    path = tmp_path / "vendor.cdx.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    components = parse_cyclonedx_components(path, source_type="vendor_manifest", tool_name="vendor")
    assert components
    component = components[0]
    assert component.component_role == "sca_validation_fixture"
    assert component.included_in_product_build is False
    assert component.included_in_runtime_artifact is False
