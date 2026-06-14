from __future__ import annotations

import json
import logging
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Iterable

from app.domain.cpe23 import parse_cpe23 as _parse_cpe23
from app.db.models import VulnerabilityBundle

logger = logging.getLogger(__name__)

class NvdContextRepository:
    def __init__(
        self,
        *,
        allowed_root: Path,
        max_configurations: int,
        max_context_chars: int,
    ) -> None:
        self.allowed_root = allowed_root
        self.max_configurations = max_configurations
        self.max_context_chars = max_context_chars

    def retrieve(
        self,
        *,
        bundle: VulnerabilityBundle | None,
        cve_id: str,
        component_cpe: str | None,
        scanner_evidence: list[dict[str, Any]] | None,
    ) -> dict[str, Any]:
        bundle_context = _bundle_context(bundle)
        if bundle is None or not bundle.nvd_context_path:
            return _unavailable(bundle_context, "bundle_without_nvd_context")

        try:
            index_path = self._validated_path(bundle.nvd_context_path)
            with closing(self._connect(index_path)) as connection:
                cve = connection.execute(
                    """
                    SELECT
                        source_identifier,
                        published,
                        last_modified,
                        vuln_status,
                        description,
                        references_json,
                        weaknesses_json
                    FROM cve_context
                    WHERE cve_id = ?
                    """,
                    (cve_id.upper(),),
                ).fetchone()
                if cve is None:
                    return {
                        **bundle_context,
                        "retrieval_quality": "not_found",
                        "cve_id": cve_id.upper(),
                        "configurations": [],
                        "nvd_cpe_matches": [],
                        "configurations_truncated": False,
                        "matches_truncated": False,
                        "references_truncated": False,
                        "weaknesses_truncated": False,
                        "truncated": False,
                    }

                configuration_indexes, selection_basis = self._configuration_indexes(
                    connection,
                    cve_id.upper(),
                    component_cpe,
                    scanner_evidence,
                )
                configurations, loaded_indexes, configurations_truncated = self._load_configurations(
                    connection,
                    cve_id.upper(),
                    configuration_indexes,
                )
                matches, matches_truncated = self._load_matches(
                    connection,
                    cve_id.upper(),
                    loaded_indexes,
                )
                references = json.loads(cve[5])
                weaknesses = json.loads(cve[6])
                bounded_references, references_truncated = _bounded_json_list(
                    references,
                    item_limit=30,
                    char_limit=4000,
                )
                bounded_weaknesses, weaknesses_truncated = _bounded_json_list(
                    weaknesses,
                    item_limit=20,
                    char_limit=2000,
                )
                truncated = any(
                    (
                        configurations_truncated,
                        matches_truncated,
                        references_truncated,
                        weaknesses_truncated,
                    )
                )
                retrieval_quality = "partial" if truncated else "complete"
        except (OSError, ValueError, sqlite3.Error, json.JSONDecodeError) as exc:
            logger.warning("NVD context retrieval failed for %s: %s", cve_id, exc)
            return _unavailable(bundle_context, "index_unavailable")

        return {
            **bundle_context,
            "retrieval_quality": retrieval_quality,
            "selection_basis": selection_basis,
            "cve_id": cve_id.upper(),
            "source_identifier": cve[0],
            "published": cve[1],
            "last_modified": cve[2],
            "vuln_status": cve[3],
            "description": cve[4],
            "references": bounded_references,
            "weaknesses": bounded_weaknesses,
            "configurations": configurations,
            "nvd_cpe_matches": matches,
            "configurations_truncated": configurations_truncated,
            "matches_truncated": matches_truncated,
            "references_truncated": references_truncated,
            "weaknesses_truncated": weaknesses_truncated,
            "truncated": truncated,
        }

    def _validated_path(self, raw_path: str) -> Path:
        root = self.allowed_root.resolve(strict=True)
        path = Path(raw_path).resolve(strict=True)
        if not path.is_file() or not path.is_relative_to(root):
            raise ValueError("NVD context path is outside the configured immutable bundle root")
        return path

    @staticmethod
    def _connect(path: Path) -> sqlite3.Connection:
        connection = sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)
        connection.row_factory = sqlite3.Row
        return connection

    def _configuration_indexes(
        self,
        connection: sqlite3.Connection,
        cve_id: str,
        component_cpe: str | None,
        scanner_evidence: list[dict[str, Any]] | None,
    ) -> tuple[list[int], str]:
        selected_indexes: set[int] = set()
        selection_sources: list[str] = []
        scanner_cpes = sorted(set(_scanner_found_cpes(scanner_evidence)))[:100]
        if scanner_cpes:
            placeholders = ",".join("?" for _ in scanner_cpes)
            rows = connection.execute(
                f"""
                SELECT DISTINCT configuration_index
                FROM cpe_match
                WHERE cve_id = ?
                  AND criteria IN ({placeholders})
                ORDER BY configuration_index
                """,
                (cve_id, *scanner_cpes),
            ).fetchall()
            if rows:
                selected_indexes.update(int(row[0]) for row in rows)
                selection_sources.append("exact_scanner_cpe")

        identity = _parse_cpe23(component_cpe)
        if (
            identity is not None
            and identity.part
            and identity.vendor
            and identity.product
        ):
            rows = connection.execute(
                """
                SELECT DISTINCT configuration_index
                FROM cpe_match
                WHERE cve_id = ?
                  AND part = ?
                  AND vendor = ?
                  AND product = ?
                ORDER BY configuration_index
                """,
                (cve_id, identity.part, identity.vendor, identity.product),
            ).fetchall()
            if rows:
                selected_indexes.update(int(row[0]) for row in rows)
                selection_sources.append("component_cpe")

        if selected_indexes:
            return sorted(selected_indexes), "+".join(selection_sources)

        rows = connection.execute(
            """
            SELECT configuration_index
            FROM cve_configuration
            WHERE cve_id = ?
            ORDER BY configuration_index
            """,
            (cve_id,),
        ).fetchall()
        return [int(row[0]) for row in rows], "cve_only"

    def _load_configurations(
        self,
        connection: sqlite3.Connection,
        cve_id: str,
        indexes: list[int],
    ) -> tuple[list[dict[str, Any]], list[int], bool]:
        selected = indexes[: self.max_configurations]
        truncated = len(indexes) > len(selected)
        configurations: list[dict[str, Any]] = []
        loaded_indexes: list[int] = []
        used_chars = 0
        for index in selected:
            row = connection.execute(
                """
                SELECT configuration_json
                FROM cve_configuration
                WHERE cve_id = ? AND configuration_index = ?
                """,
                (cve_id, index),
            ).fetchone()
            if row is None:
                continue
            serialized = str(row[0])
            if used_chars + len(serialized) > self.max_context_chars:
                truncated = True
                continue
            configurations.append(
                {
                    "configuration_index": index,
                    "configuration": json.loads(serialized),
                }
            )
            loaded_indexes.append(index)
            used_chars += len(serialized)
        return configurations, loaded_indexes, truncated

    @staticmethod
    def _load_matches(
        connection: sqlite3.Connection,
        cve_id: str,
        indexes: list[int],
    ) -> tuple[list[dict[str, Any]], bool]:
        if not indexes:
            return [], False
        placeholders = ",".join("?" for _ in indexes)
        rows = connection.execute(
            f"""
            SELECT
                configuration_index,
                node_path,
                criteria,
                match_criteria_id,
                vulnerable,
                version_start_including,
                version_start_excluding,
                version_end_including,
                version_end_excluding
            FROM cpe_match
            WHERE cve_id = ?
              AND configuration_index IN ({placeholders})
            ORDER BY configuration_index, node_path, match_index
            LIMIT 101
            """,
            (cve_id, *indexes),
        ).fetchall()
        truncated = len(rows) > 100
        return [
            {
                "configuration_index": row[0],
                "node_path": row[1],
                "criteria": row[2],
                "match_criteria_id": row[3],
                "vulnerable": bool(row[4]),
                "version_start_including": row[5],
                "version_start_excluding": row[6],
                "version_end_including": row[7],
                "version_end_excluding": row[8],
            }
            for row in rows[:100]
        ], truncated


def _scanner_found_cpes(
    scanner_evidence: list[dict[str, Any]] | None,
) -> Iterable[str]:
    for detail in scanner_evidence or []:
        found = detail.get("found")
        if not isinstance(found, dict):
            continue
        cpes = found.get("cpes")
        if isinstance(cpes, list):
            for cpe in cpes:
                if isinstance(cpe, str) and cpe:
                    yield cpe


def _bundle_context(bundle: VulnerabilityBundle | None) -> dict[str, Any]:
    if bundle is None:
        return {"bundle": None}
    return {
        "bundle": {
            "id": str(bundle.id),
            "name": bundle.bundle_name,
            "version": bundle.bundle_version,
            "sha256": bundle.sha256,
            "nvd_context_sha256": bundle.nvd_context_sha256,
            "generated_at": bundle.generated_at.isoformat(),
        }
    }


def _unavailable(bundle_context: dict[str, Any], reason: str) -> dict[str, Any]:
    return {
        **bundle_context,
        "retrieval_quality": "unavailable",
        "reason": reason,
        "configurations": [],
        "nvd_cpe_matches": [],
        "configurations_truncated": False,
        "matches_truncated": False,
        "references_truncated": False,
        "weaknesses_truncated": False,
        "truncated": False,
    }


def _bounded_json_list(
    value: Any,
    *,
    item_limit: int,
    char_limit: int,
) -> tuple[list[Any], bool]:
    if not isinstance(value, list):
        return [], False
    selected: list[Any] = []
    used_chars = 0
    for item in value[:item_limit]:
        serialized = json.dumps(item, ensure_ascii=False, separators=(",", ":"))
        if used_chars + len(serialized) > char_limit:
            return selected, True
        selected.append(item)
        used_chars += len(serialized)
    return selected, len(value) > len(selected)
