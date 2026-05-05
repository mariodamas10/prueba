from __future__ import annotations

from ingestor.models import RawComponent
from ingestor.normalize import normalize_components


def test_normalize_components_merges_sources():
    raw_components = [
        RawComponent(
            raw_id="syft:0",
            name="libfoo",
            version="1.0.0",
            purl="pkg:generic/libfoo@1.0.0",
            cpe=None,
            bom_ref="pkg:generic/libfoo@1.0.0",
            source_type="syft_sbom",
            tool_name="syft",
            artifact_path="sbom-source.cyclonedx.json",
            evidence_path=None,
        ),
        RawComponent(
            raw_id="emba:0",
            name="libfoo",
            version="1.0.0",
            purl="pkg:generic/libfoo@1.0.0",
            cpe=None,
            bom_ref="pkg:generic/libfoo@1.0.0",
            source_type="emba_sbom",
            tool_name="emba",
            artifact_path="EMBA_cyclonedx_sbom.json",
            evidence_path=None,
        ),
    ]

    normalized = normalize_components(raw_components)
    assert len(normalized.components) == 1
    component = next(iter(normalized.components.values()))
    assert component.review_status == "auto_accepted"
    assert component.confidence >= 0.9
