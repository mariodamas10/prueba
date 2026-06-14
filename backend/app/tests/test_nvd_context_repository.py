from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from types import SimpleNamespace
from uuid import uuid4

from app.domain.cpe23 import parse_cpe23
from app.repositories.nvd_context_repository import NvdContextRepository


def _create_index(path) -> None:
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        CREATE TABLE cve_context (
            cve_id TEXT PRIMARY KEY,
            source_identifier TEXT,
            published TEXT,
            last_modified TEXT,
            vuln_status TEXT,
            description TEXT,
            references_json TEXT NOT NULL,
            weaknesses_json TEXT NOT NULL
        );
        CREATE TABLE cve_configuration (
            cve_id TEXT NOT NULL,
            configuration_index INTEGER NOT NULL,
            configuration_json TEXT NOT NULL,
            PRIMARY KEY (cve_id, configuration_index)
        );
        CREATE TABLE cpe_match (
            cve_id TEXT NOT NULL,
            configuration_index INTEGER NOT NULL,
            node_path TEXT NOT NULL,
            match_index INTEGER NOT NULL,
            criteria TEXT NOT NULL,
            match_criteria_id TEXT,
            vulnerable INTEGER NOT NULL,
            version_start_including TEXT,
            version_start_excluding TEXT,
            version_end_including TEXT,
            version_end_excluding TEXT,
            part TEXT,
            vendor TEXT,
            product TEXT
        );
        """
    )
    configuration = {
        "operator": "AND",
        "nodes": [
            {
                "operator": "OR",
                "negate": False,
                "cpeMatch": [
                    {
                        "vulnerable": True,
                        "criteria": "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*",
                        "versionEndExcluding": "8.11.1",
                    }
                ],
            },
            {
                "operator": "OR",
                "negate": True,
                "cpeMatch": [
                    {
                        "vulnerable": False,
                        "criteria": "cpe:2.3:o:example:platform:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "10",
                        "versionEndIncluding": "12",
                    }
                ],
            },
        ],
    }
    connection.execute(
        "INSERT INTO cve_context VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "CVE-2026-0001",
            "nvd@nist.gov",
            "2026-01-01",
            "2026-01-02",
            "Analyzed",
            "Example",
            "[]",
            "[]",
        ),
    )
    connection.execute(
        "INSERT INTO cve_configuration VALUES (?, ?, ?)",
        ("CVE-2026-0001", 0, json.dumps(configuration)),
    )
    connection.execute(
        "INSERT INTO cpe_match VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "CVE-2026-0001",
            0,
            "nodes[0]",
            0,
            "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*",
            "match-id",
            1,
            None,
            None,
            None,
            "8.11.1",
            "a",
            "haxx",
            "curl",
        ),
    )
    connection.execute(
        "INSERT INTO cpe_match VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "CVE-2026-0001",
            0,
            "nodes[1]",
            1,
            "cpe:2.3:o:example:platform:*:*:*:*:*:*:*:*",
            "platform-match-id",
            0,
            "10",
            None,
            "12",
            None,
            "o",
            "example",
            "platform",
        ),
    )
    connection.commit()
    connection.close()


def test_nvd_context_prefers_exact_scanner_cpe_and_preserves_tree(tmp_path):
    index_path = tmp_path / "bundle" / "nvd" / "nvd-context.sqlite"
    index_path.parent.mkdir(parents=True)
    _create_index(index_path)
    bundle = SimpleNamespace(
        id=uuid4(),
        bundle_name="bundle",
        bundle_version="v1",
        sha256="a" * 64,
        nvd_context_sha256="b" * 64,
        nvd_context_path=str(index_path),
        generated_at=datetime(2026, 1, 1),
    )
    repository = NvdContextRepository(
        allowed_root=tmp_path,
        max_configurations=4,
        max_context_chars=16000,
    )

    context = repository.retrieve(
        bundle=bundle,
        cve_id="CVE-2026-0001",
        component_cpe="cpe:2.3:a:haxx:curl:8.10.0:*:*:*:*:*:*:*",
        scanner_evidence=[
            {
                "found": {
                    "cpes": ["cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*"],
                }
            }
        ],
    )

    assert context["retrieval_quality"] == "complete"
    assert context["selection_basis"] == "exact_scanner_cpe+component_cpe"
    assert context["configurations"][0]["configuration"]["operator"] == "AND"
    assert context["nvd_cpe_matches"][0]["version_end_excluding"] == "8.11.1"
    platform_node = context["configurations"][0]["configuration"]["nodes"][1]
    assert platform_node["negate"] is True
    assert platform_node["cpeMatch"][0]["vulnerable"] is False
    assert platform_node["cpeMatch"][0]["versionStartIncluding"] == "10"
    assert platform_node["cpeMatch"][0]["versionEndIncluding"] == "12"


def test_cpe_parser_handles_escaped_product_separator():
    identity = parse_cpe23(r"cpe:2.3:a:vendor:product\:module:*:*:*:*:*:*:*:*")

    assert identity is not None
    assert identity.product == "product:module"
