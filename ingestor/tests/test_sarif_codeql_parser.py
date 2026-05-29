from __future__ import annotations

import json

from ingestor.parsers.sarif_codeql import parse_sarif_codeql


def test_codeql_sarif_parser(fixtures_dir):
    path = fixtures_dir / "sast" / "codeql.sarif"
    findings = parse_sarif_codeql(path)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "cpp/use-after-free"
    assert finding.cwe_ids == "CWE-416"
    assert finding.locations


def test_codeql_sarif_parser_canonicalizes_prefixed_cwe_tags(tmp_path):
    payload = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "cpp/useless-expression",
                                "name": "Useless expression",
                                "properties": {
                                    "tags": [
                                        "security",
                                        "external/cwe/cwe-546",
                                    ]
                                },
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "cpp/useless-expression",
                        "message": {"text": "Expression has no effect."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/control.c"},
                                    "region": {"startLine": 60},
                                }
                            }
                        ],
                    }
                ],
            }
        ]
    }
    path = tmp_path / "codeql.sarif"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = parse_sarif_codeql(path)
    assert findings[0].cwe_ids == "CWE-546"
