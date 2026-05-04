from __future__ import annotations

from ingestor.parsers.coverity import parse_coverity_compliance


def test_coverity_compliance_parser(fixtures_dir):
    cert_path = fixtures_dir / "compliance" / "coverity-cert.json"
    cert_findings = parse_coverity_compliance(cert_path, standard="CERT_C")
    assert cert_findings
    assert cert_findings[0].standard == "CERT_C"

    misra_path = fixtures_dir / "compliance" / "coverity-misra.json"
    misra_findings = parse_coverity_compliance(misra_path, standard="MISRA_C_2012")
    assert misra_findings
    assert misra_findings[0].standard == "MISRA_C_2012"
