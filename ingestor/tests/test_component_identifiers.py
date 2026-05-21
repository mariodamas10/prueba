from __future__ import annotations

from ingestor.component_identifiers import first_cpe, first_purl


def test_first_purl_accepts_only_package_urls():
    assert first_purl(" pkg:generic/zlib@1.2.11 ") == "pkg:generic/zlib@1.2.11"
    assert first_purl("cpe:2.3:a:zlib:zlib:1.2.11:*:*:*:*:*:*:*") is None


def test_first_cpe_accepts_singular_and_plural_cpe_values():
    assert first_cpe(None, ["", " cpe:2.3:a:openbsd:openssh:8.0:p1:*:*:*:*:*:* "]) == (
        "cpe:2.3:a:openbsd:openssh:8.0:p1:*:*:*:*:*:*"
    )
    assert first_cpe("pkg:generic/openssh@8.0p1") is None
