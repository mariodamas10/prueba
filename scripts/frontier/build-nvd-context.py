#!/usr/bin/env python3
"""Build a read-only SQLite retrieval index from official NVD JSON 2.0 feeds."""

from __future__ import annotations

import argparse
import gzip
import json
import sqlite3
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

SCHEMA_VERSION = "1"


@dataclass(frozen=True)
class Cpe23:
    part: str
    vendor: str
    product: str


def parse_cpe23(criteria: str) -> Cpe23 | None:
    prefix = "cpe:2.3:"
    if not criteria.startswith(prefix):
        return None
    fields = _split_escaped(criteria[len(prefix) :], ":")
    if len(fields) != 11:
        return None
    return Cpe23(
        part=_unescape_cpe(fields[0]).lower(),
        vendor=_unescape_cpe(fields[1]).lower(),
        product=_unescape_cpe(fields[2]).lower(),
    )


def _split_escaped(value: str, separator: str) -> list[str]:
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for character in value:
        if escaped:
            current.extend(("\\", character))
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == separator:
            fields.append("".join(current))
            current = []
        else:
            current.append(character)
    if escaped:
        current.append("\\")
    fields.append("".join(current))
    return fields


def _unescape_cpe(value: str) -> str:
    result: list[str] = []
    escaped = False
    for character in value:
        if escaped:
            result.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        else:
            result.append(character)
    if escaped:
        result.append("\\")
    return "".join(result)


def open_feed(path: Path) -> dict[str, Any]:
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        feed = json.load(handle)
    if (
        not isinstance(feed, dict)
        or feed.get("format") != "NVD_CVE"
        or str(feed.get("version")) != "2.0"
        or not isinstance(feed.get("vulnerabilities"), list)
    ):
        raise ValueError(f"{path} is not an NVD JSON 2.0 vulnerability feed")
    return feed


def build_database(output: Path, feeds: Iterable[Path], report_path: Path | None = None) -> dict[str, Any]:
    feed_paths = list(feeds)
    if not feed_paths:
        raise ValueError("at least one NVD feed is required")

    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(f".{output.name}.tmp")
    temporary.unlink(missing_ok=True)

    connection = sqlite3.connect(temporary)
    try:
        _create_schema(connection)
        total_cves = 0
        total_configurations = 0
        total_matches = 0
        feed_report: list[dict[str, Any]] = []

        for feed_path in feed_paths:
            feed = open_feed(feed_path)
            feed_cves = 0
            feed_configurations = 0
            feed_matches = 0
            with connection:
                for wrapper in feed["vulnerabilities"]:
                    if not isinstance(wrapper, dict) or not isinstance(wrapper.get("cve"), dict):
                        continue
                    cve = wrapper["cve"]
                    cve_id = cve.get("id")
                    if not isinstance(cve_id, str) or not cve_id.startswith("CVE-"):
                        continue
                    configurations, matches = _replace_cve(connection, cve_id.upper(), cve)
                    feed_cves += 1
                    feed_configurations += configurations
                    feed_matches += matches

            total_cves += feed_cves
            total_configurations += feed_configurations
            total_matches += feed_matches
            feed_report.append(
                {
                    "file": feed_path.name,
                    "cves": feed_cves,
                    "configurations": feed_configurations,
                    "cpe_matches": feed_matches,
                }
            )
            print(
                f"[OK] {feed_path.name}: {feed_cves} CVEs, "
                f"{feed_configurations} configurations, {feed_matches} CPE matches"
            )

        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with connection:
            connection.executemany(
                "INSERT INTO metadata (key, value) VALUES (?, ?)",
                (
                    ("schema_version", SCHEMA_VERSION),
                    ("generated_at_utc", generated_at),
                    ("source", "NVD JSON 2.0 vulnerability feeds"),
                ),
            )
        connection.execute("ANALYZE")
        connection.execute("PRAGMA optimize")
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise RuntimeError(f"SQLite integrity check failed: {integrity}")
    except Exception:
        connection.close()
        temporary.unlink(missing_ok=True)
        raise
    else:
        connection.close()

    temporary.replace(output)
    report = {
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": generated_at,
        "source": "https://nvd.nist.gov/feeds/json/cve/2.0/",
        "feeds": feed_report,
        "totals": {
            "cves": total_cves,
            "configurations": total_configurations,
            "cpe_matches": total_matches,
        },
    }
    if report_path is not None:
        report_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    return report


def _create_schema(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        PRAGMA journal_mode=DELETE;
        PRAGMA synchronous=FULL;
        PRAGMA foreign_keys=ON;

        CREATE TABLE metadata (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        ) WITHOUT ROWID;

        CREATE TABLE cve_context (
            cve_id             TEXT PRIMARY KEY,
            source_identifier  TEXT,
            published          TEXT,
            last_modified      TEXT,
            vuln_status        TEXT,
            description        TEXT,
            references_json    TEXT NOT NULL,
            weaknesses_json    TEXT NOT NULL
        ) WITHOUT ROWID;

        CREATE TABLE cve_configuration (
            cve_id             TEXT NOT NULL,
            configuration_index INTEGER NOT NULL,
            configuration_json TEXT NOT NULL,
            PRIMARY KEY (cve_id, configuration_index),
            FOREIGN KEY (cve_id) REFERENCES cve_context(cve_id) ON DELETE CASCADE
        ) WITHOUT ROWID;

        CREATE TABLE cpe_match (
            cve_id                  TEXT NOT NULL,
            configuration_index     INTEGER NOT NULL,
            node_path               TEXT NOT NULL,
            match_index             INTEGER NOT NULL,
            criteria                TEXT NOT NULL,
            match_criteria_id       TEXT,
            vulnerable              INTEGER NOT NULL,
            version_start_including TEXT,
            version_start_excluding TEXT,
            version_end_including   TEXT,
            version_end_excluding   TEXT,
            part                    TEXT,
            vendor                  TEXT,
            product                 TEXT,
            PRIMARY KEY (cve_id, configuration_index, node_path, match_index),
            FOREIGN KEY (cve_id, configuration_index)
                REFERENCES cve_configuration(cve_id, configuration_index) ON DELETE CASCADE
        ) WITHOUT ROWID;

        CREATE INDEX idx_cpe_match_cve_identity
            ON cpe_match (cve_id, part, vendor, product);
        CREATE INDEX idx_cpe_match_criteria
            ON cpe_match (cve_id, criteria);
        """
    )


def _replace_cve(connection: sqlite3.Connection, cve_id: str, cve: dict[str, Any]) -> tuple[int, int]:
    connection.execute("DELETE FROM cve_context WHERE cve_id = ?", (cve_id,))
    connection.execute(
        """
        INSERT INTO cve_context (
            cve_id,
            source_identifier,
            published,
            last_modified,
            vuln_status,
            description,
            references_json,
            weaknesses_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            cve_id,
            _text(cve.get("sourceIdentifier")),
            _text(cve.get("published")),
            _text(cve.get("lastModified")),
            _text(cve.get("vulnStatus")),
            _english_description(cve.get("descriptions")),
            _compact_json(cve.get("references") if isinstance(cve.get("references"), list) else []),
            _compact_json(cve.get("weaknesses") if isinstance(cve.get("weaknesses"), list) else []),
        ),
    )

    configurations = cve.get("configurations")
    if not isinstance(configurations, list):
        configurations = []

    match_count = 0
    for configuration_index, configuration in enumerate(configurations):
        if not isinstance(configuration, dict):
            continue
        connection.execute(
            """
            INSERT INTO cve_configuration (cve_id, configuration_index, configuration_json)
            VALUES (?, ?, ?)
            """,
            (cve_id, configuration_index, _compact_json(configuration)),
        )
        for node_path, match_index, match in _iter_cpe_matches(configuration):
            criteria = _text(match.get("criteria")) or _text(match.get("cpe23Uri"))
            if not criteria:
                continue
            parsed = parse_cpe23(criteria)
            connection.execute(
                """
                INSERT INTO cpe_match (
                    cve_id,
                    configuration_index,
                    node_path,
                    match_index,
                    criteria,
                    match_criteria_id,
                    vulnerable,
                    version_start_including,
                    version_start_excluding,
                    version_end_including,
                    version_end_excluding,
                    part,
                    vendor,
                    product
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cve_id,
                    configuration_index,
                    node_path,
                    match_index,
                    criteria,
                    _text(match.get("matchCriteriaId")),
                    1 if match.get("vulnerable") is True else 0,
                    _text(match.get("versionStartIncluding")),
                    _text(match.get("versionStartExcluding")),
                    _text(match.get("versionEndIncluding")),
                    _text(match.get("versionEndExcluding")),
                    parsed.part if parsed else None,
                    parsed.vendor if parsed else None,
                    parsed.product if parsed else None,
                ),
            )
            match_count += 1
    return len(configurations), match_count


def _iter_cpe_matches(configuration: dict[str, Any]) -> Iterator[tuple[str, int, dict[str, Any]]]:
    nodes = configuration.get("nodes")
    if not isinstance(nodes, list):
        return
    for node_index, node in enumerate(nodes):
        if isinstance(node, dict):
            yield from _walk_node(node, f"nodes[{node_index}]")


def _walk_node(node: dict[str, Any], path: str) -> Iterator[tuple[str, int, dict[str, Any]]]:
    matches = node.get("cpeMatch")
    if not isinstance(matches, list):
        matches = node.get("cpe_match")
    if isinstance(matches, list):
        for match_index, match in enumerate(matches):
            if isinstance(match, dict):
                yield path, match_index, match

    children = node.get("children")
    if isinstance(children, list):
        for child_index, child in enumerate(children):
            if isinstance(child, dict):
                yield from _walk_node(child, f"{path}.children[{child_index}]")


def _english_description(value: Any) -> str | None:
    if not isinstance(value, list):
        return None
    for item in value:
        if isinstance(item, dict) and item.get("lang") == "en":
            return _text(item.get("value"))
    return None


def _compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def _feed_paths(input_dir: Path) -> list[Path]:
    return sorted(input_dir.glob("nvdcve-2.0-*.json.gz"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()

    try:
        feeds = _feed_paths(args.input)
        if not feeds:
            raise ValueError(f"no official NVD JSON 2.0 feeds found in {args.input}")
        build_database(args.output, feeds, args.report)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError, sqlite3.Error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
