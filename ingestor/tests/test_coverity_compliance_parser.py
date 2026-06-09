from __future__ import annotations

import json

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


def test_coverity_compliance_parser_uses_main_event_location(tmp_path):
    payload = {
        "issues": [
            {
                "checkerName": "MISRA C-2012 Directive 4.11",
                "checkerProperties": {
                    "impact": "Low",
                    "subcategoryShortDescription": "Example rule",
                },
                "mainEventFilePathname": "/opt/src/bridge.c",
                "strippedMainEventFilePathname": "src/bridge.c",
                "mainEventLineNumber": 664,
            }
        ]
    }
    path = tmp_path / "coverity-misra.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = parse_coverity_compliance(path, standard="MISRA_C_2012")
    assert findings
    assert findings[0].file_path == "src/bridge.c"
    assert findings[0].start_line == 664


def test_coverity_compliance_parser_strips_host_jenkins_workspace(tmp_path):
    payload = {
        "issues": [
            {
                "checkerName": "CERT C EXP33-C",
                "checkerProperties": {"impact": "Medium"},
                "mainEventFilePathname": (
                    "/var/lib/jenkins/workspace/"
                    "mosquitto-devsecops-local/lib/socks_mosq.c"
                ),
                "mainEventLineNumber": 91,
            }
        ]
    }
    path = tmp_path / "coverity-cert.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = parse_coverity_compliance(
        path,
        standard="CERT_C",
        source_root="/workspace",
    )

    assert findings[0].file_path == "lib/socks_mosq.c"
