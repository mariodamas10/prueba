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


def test_normalize_components_merges_purl_variants_with_trailing_punctuation():
    raw_components = [
        RawComponent(
            raw_id="emba:glibc:1",
            name="glibc",
            version="2.36-9+deb12u13stablereleaseversion2.36",
            purl="pkg:binary/mosquitto/glibc@2.36-9+deb12u13stablereleaseversion2.36?arch=x86-64&distro=mosquitto-devsecops-lab-2.0.18",
            cpe="cpe:2.3:a:gnu:glibc:2.36-9+deb12u13stablereleaseversion2.36:*:*:*:*:*:*:*:*",
            bom_ref="ref-1",
            source_type="emba_sbom",
            tool_name="emba",
            artifact_path="sbom.json",
            evidence_path=None,
        ),
        RawComponent(
            raw_id="emba:glibc:2",
            name="glibc",
            version="2.36-9+deb12u13stablereleaseversion2.36.",
            purl="pkg:binary/mosquitto/glibc@2.36-9+deb12u13stablereleaseversion2.36.?arch=x86-64&distro=mosquitto-devsecops-lab-2.0.18",
            cpe="cpe:2.3:a:gnu:glibc:2.36-9+deb12u13stablereleaseversion2.36.:*:*:*:*:*:*:*:*",
            bom_ref="ref-2",
            source_type="emba_sbom",
            tool_name="emba",
            artifact_path="sbom.json",
            evidence_path=None,
        ),
    ]

    normalized = normalize_components(raw_components)

    assert len(normalized.components) == 1
    component = next(iter(normalized.components.values()))
    assert component.purl == "pkg:binary/mosquitto/glibc@2.36-9+deb12u13stablereleaseversion2.36"
    assert component.version == "2.36-9+deb12u13stablereleaseversion2.36"
    assert component.cpe == "cpe:2.3:a:gnu:glibc:2.36-9+deb12u13stablereleaseversion2.36:*:*:*:*:*:*:*:*"


def test_normalize_components_merges_name_version_when_one_source_has_cpe():
    raw_components = [
        RawComponent(
            raw_id="grype:botan",
            name="botan",
            version="3.7.1",
            purl=None,
            cpe=None,
            bom_ref=None,
            source_type="external",
            tool_name="grype",
            artifact_path="grype-manual-manifest.json",
            evidence_path=None,
        ),
        RawComponent(
            raw_id="manual:botan",
            name="botan",
            version="3.7.1",
            purl=None,
            cpe="cpe:2.3:a:botan_project:botan:3.7.1:*:*:*:*:*:*:*",
            bom_ref="manual:botan",
            source_type="manual_manifest",
            tool_name="manual-manifest",
            artifact_path="manual-manifest.cdx.json",
            evidence_path=None,
            component_role="sca_validation_fixture",
            included_in_product_build=False,
            included_in_runtime_artifact=False,
        ),
    ]

    normalized = normalize_components(raw_components)

    assert len(normalized.components) == 1
    component = next(iter(normalized.components.values()))
    assert component.name == "botan"
    assert component.version == "3.7.1"
    assert component.cpe == "cpe:2.3:a:botan_project:botan:3.7.1:*:*:*:*:*:*:*"
    assert component.component_role == "sca_validation_fixture"
    assert component.included_in_product_build is False
