from __future__ import annotations

import json

from ingestor.parsers.checksec import parse_checksec


def test_checksec_parser(fixtures_dir):
    path = fixtures_dir / "hardening" / "checksec.json"
    results = parse_checksec(path)
    assert len(results) == 1
    result = results[0]
    assert result.nx is True
    assert result.pie is True
    assert result.relro == "full"
    assert result.canary is True
    assert result.fortify_source is True
    assert result.passed is True


def test_checksec_dict_format_parsed(tmp_path):
    payload = {
        "build/src/mosquitto": {
            "relro": "full",
            "canary": "yes",
            "nx": "yes",
            "pie": "yes",
            "symbols": "no",
            "fortify_source": "yes",
        }
    }
    path = tmp_path / "checksec.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    results = parse_checksec(path)
    assert len(results) == 1
    result = results[0]
    assert result.binary_path == "build/src/mosquitto"
    assert result.stripped is True
    assert result.passed is True
