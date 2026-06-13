from __future__ import annotations

import gzip
import importlib.util
import json
import sqlite3
import sys
from pathlib import Path


def _load_builder():
    path = Path(__file__).parents[2] / "scripts" / "frontier" / "build-nvd-context.py"
    spec = importlib.util.spec_from_file_location("build_nvd_context", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_builder_preserves_configuration_tree_and_escaped_cpe(tmp_path):
    builder = _load_builder()
    feed_dir = tmp_path / "feeds"
    feed_dir.mkdir()
    feed_path = feed_dir / "nvdcve-2.0-2026.json.gz"
    payload = {
        "format": "NVD_CVE",
        "version": "2.0",
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-0001",
                    "sourceIdentifier": "nvd@nist.gov",
                    "published": "2026-01-01T00:00:00.000",
                    "lastModified": "2026-01-02T00:00:00.000",
                    "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": "Example."}],
                    "references": [{"url": "https://example.test/CVE-2026-0001"}],
                    "weaknesses": [],
                    "configurations": [
                        {
                            "operator": "AND",
                            "negate": False,
                            "nodes": [
                                {
                                    "operator": "OR",
                                    "negate": True,
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": (
                                                r"cpe:2.3:a:vendor:product\:module:*:*:*:*:*:*:*:*"
                                            ),
                                            "matchCriteriaId": "match-1",
                                            "versionEndExcluding": "2.0",
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            }
        ],
    }
    with gzip.open(feed_path, "wt", encoding="utf-8") as handle:
        json.dump(payload, handle)

    output = tmp_path / "nvd-context.sqlite"
    report = builder.build_database(output, [feed_path])

    connection = sqlite3.connect(output)
    stored_configuration = json.loads(
        connection.execute(
            "SELECT configuration_json FROM cve_configuration WHERE cve_id = ?",
            ("CVE-2026-0001",),
        ).fetchone()[0]
    )
    match = connection.execute(
        "SELECT vendor, product, vulnerable, match_criteria_id FROM cpe_match"
    ).fetchone()
    connection.close()

    assert stored_configuration["operator"] == "AND"
    assert stored_configuration["nodes"][0]["negate"] is True
    assert match == ("vendor", "product:module", 1, "match-1")
    assert report["totals"] == {"cves": 1, "configurations": 1, "cpe_matches": 1}
