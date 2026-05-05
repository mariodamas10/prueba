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
                "strippedMainEventFilePathname": "src/main.c",
                "mainEventLineNumber": 42,
            }
        ]
    }
    path = tmp_path / "coverity-standard.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = parse_coverity_sast(path)
    assert findings
    assert findings[0].locations
    assert findings[0].locations[0].file_path == "src/main.c"
