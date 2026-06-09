from __future__ import annotations

import json

from ingestor.parsers.coverity import parse_coverity_sast


def test_coverity_sast_parser(fixtures_dir):
    path = fixtures_dir / "sast" / "coverity-standard.json"
    findings = parse_coverity_sast(path)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "USE_AFTER_FREE"
    assert finding.locations


def test_coverity_sast_parser_creates_location_from_main_event(tmp_path):
    payload = {
        "issues": [
            {
                "checkerName": "USE_AFTER_FREE",
                "checkerProperties": {"impact": "High"},
                "mainEventFilePathname": "/opt/src/main.c",
                "strippedMainEventFilePathname": "/var/lib/jenkins/workspace/project/src/main.c",
                "mainEventLineNumber": 42,
                "functionDisplayName": "control__process",
                "cweCategory": "252",
                "events": [
                    {
                        "eventDescription": "Calling function without checking return value.",
                        "filePathname": "/var/lib/jenkins/workspace/project/src/main.c",
                        "lineNumber": 43,
                    }
                ],
            }
        ]
    }
    path = tmp_path / "coverity-standard.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = parse_coverity_sast(path)
    assert findings
    assert findings[0].cwe_ids == "CWE-252"
    assert findings[0].locations
    assert findings[0].locations[0].file_path == "src/main.c"
    assert findings[0].locations[0].function_name == "control__process"
    assert findings[0].locations[1].file_path == "src/main.c"
    assert findings[0].locations[1].function_name == "control__process"
    assert findings[0].locations[1].message == "Calling function without checking return value."


def test_coverity_sast_parser_reads_checker_properties_metadata(tmp_path):
    payload = {
        "issues": [
            {
                "checkerName": "CHECKED_RETURN",
                "checkerProperties": {
                    "category": "Error handling issues",
                    "cweCategory": "252",
                    "impact": "Medium",
                    "subcategoryShortDescription": "Unchecked return value from library",
                },
                "mainEventFilePathname": "/workspace/project/src/main.c",
                "mainEventLineNumber": 7,
            }
        ]
    }
    path = tmp_path / "coverity-standard.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = parse_coverity_sast(path)

    assert findings[0].cwe_ids == "CWE-252"
    assert findings[0].category == "Error handling issues"


def test_coverity_sast_parser_trims_configured_source_root(tmp_path):
    payload = {
        "issues": [
            {
                "checkerName": "USE_AFTER_FREE",
                "checkerProperties": {"impact": "High"},
                "mainEventFilePathname": "/builds/mosquitto/src/main.c",
                "mainEventLineNumber": 42,
            }
        ]
    }
    path = tmp_path / "coverity-standard.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = parse_coverity_sast(path, source_root="/builds/mosquitto/")
    assert findings[0].locations[0].file_path == "src/main.c"


def test_coverity_sast_parser_does_not_guess_source_root(tmp_path):
    payload = {
        "issues": [
            {
                "checkerName": "USE_AFTER_FREE",
                "checkerProperties": {"impact": "High"},
                "mainEventFilePathname": "/builds/mosquitto/src/main.c",
                "mainEventLineNumber": 42,
            }
        ]
    }
    path = tmp_path / "coverity-standard.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = parse_coverity_sast(path)
    assert findings[0].locations[0].file_path == "builds/mosquitto/src/main.c"


def test_coverity_sast_parser_strips_path_when_source_root_lacks_at_suffix(tmp_path):
    """source_root without @N must still strip paths that Jenkins stamped with @N."""
    payload = {
        "issues": [
            {
                "checkerName": "NULL_RETURNS",
                "checkerProperties": {"impact": "High"},
                "mainEventFilePathname": "/var/lib/jenkins/workspace/mosquitto-devsecops-local@2/lib/X.c",
                "mainEventLineNumber": 10,
            }
        ]
    }
    path = tmp_path / "coverity-standard.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = parse_coverity_sast(path, source_root="/var/lib/jenkins/workspace/mosquitto-devsecops-local/")
    assert findings[0].locations[0].file_path == "lib/X.c"


def test_coverity_sast_parser_infers_root_from_mixed_at_suffix_findings(tmp_path):
    """When some findings have @N workspace suffix and others don't, root must still be inferred."""
    payload = {
        "issues": [
            {
                "checkerName": "NULL_RETURNS",
                "checkerProperties": {"impact": "High"},
                "mainEventFilePathname": "/var/lib/jenkins/workspace/mosquitto-devsecops-local@2/lib/X.c",
                "mainEventLineNumber": 10,
            },
            {
                "checkerName": "USE_AFTER_FREE",
                "checkerProperties": {"impact": "High"},
                "mainEventFilePathname": "/var/lib/jenkins/workspace/mosquitto-devsecops-local/src/main.c",
                "mainEventLineNumber": 42,
            },
        ]
    }
    path = tmp_path / "coverity-standard.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = parse_coverity_sast(path)
    assert findings[0].locations[0].file_path == "lib/X.c"
    assert findings[1].locations[0].file_path == "src/main.c"


def test_coverity_sast_parser_strips_host_jenkins_root_when_ingestor_uses_container_root(tmp_path):
    payload = {
        "issues": [
            {
                "checkerName": "RESOURCE_LEAK",
                "checkerProperties": {"impact": "Medium"},
                "mainEventFilePathname": (
                    "/var/lib/jenkins/workspace/"
                    "mosquitto-devsecops-local/lib/socks_mosq.c"
                ),
                "mainEventLineNumber": 88,
                "events": [
                    {
                        "filePathname": (
                            "/var/lib/jenkins/workspace/"
                            "mosquitto-devsecops-local/lib/socks_mosq.c"
                        ),
                        "lineNumber": 80,
                    }
                ],
            }
        ]
    }
    path = tmp_path / "coverity-standard.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = parse_coverity_sast(path, source_root="/workspace")

    assert findings[0].locations[0].file_path == "lib/socks_mosq.c"
    assert findings[0].locations[1].file_path == "lib/socks_mosq.c"
