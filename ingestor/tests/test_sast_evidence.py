"""Pruebas del contrato de fingerprints SAST (sast_evidence).

Regresión: el módulo fue eliminado por error en 91e567c mientras los parsers
seguían importándolo, rompiendo el ETL. Estas pruebas fijan su API pública.
"""

from ingestor.models import NormalizedSastLocation
from ingestor.sast_evidence import fallback_fingerprint, native_fingerprint


def test_native_fingerprint_is_stable_and_namespaced() -> None:
    result = native_fingerprint("codeql", "ruleId", "CWE-79")
    assert result is not None
    digest, algorithm = result
    assert algorithm == "sast-native-v1:codeql:ruleId"
    assert len(digest) == 64
    assert native_fingerprint("codeql", "ruleId", "CWE-79") == result


def test_native_fingerprint_returns_none_for_empty_value() -> None:
    assert native_fingerprint("codeql", "ruleId", None) is None
    assert native_fingerprint("codeql", "ruleId", "   ") is None


def test_fallback_fingerprint_is_deterministic_and_location_sensitive() -> None:
    location = NormalizedSastLocation(file_path="src/main.c", start_line=10, function_name="handle")
    base = dict(tool_name="coverity", rule_id="R1", message="buffer overflow", cwe_ids="CWE-120")

    digest, algorithm = fallback_fingerprint(locations=[location], **base)
    assert algorithm == "sast-fallback-v1"
    assert len(digest) == 64
    assert fallback_fingerprint(locations=[location], **base)[0] == digest

    other = NormalizedSastLocation(file_path="src/other.c", start_line=10)
    assert fallback_fingerprint(locations=[other], **base)[0] != digest


def test_fallback_fingerprint_tolerates_empty_locations() -> None:
    digest, _ = fallback_fingerprint(
        tool_name="coverity", rule_id="R1", message="m", cwe_ids=None, locations=[]
    )
    assert len(digest) == 64
