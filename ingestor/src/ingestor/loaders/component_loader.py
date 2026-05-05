from __future__ import annotations

from typing import Optional


def upsert_product_component(
    cursor,
    execution_id: str,
    name: str,
    version: Optional[str],
    purl: Optional[str],
    cpe: Optional[str],
    component_role: str,
    included_in_product_build: bool,
    included_in_runtime_artifact: bool,
    confidence: float,
    manually_reviewed: bool,
    review_status: str,
    notes: Optional[str],
) -> str:
    cursor.execute(
        """
        INSERT INTO product_component (
            execution_id,
            name,
            version,
            purl,
            cpe,
            component_role,
            included_in_product_build,
            included_in_runtime_artifact,
            confidence,
            manually_reviewed,
            review_status,
            notes
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            execution_id,
            name,
            version,
            purl,
            cpe,
            component_role,
            included_in_product_build,
            included_in_runtime_artifact,
            confidence,
            manually_reviewed,
            review_status,
            notes,
        ),
    )
    return cursor.fetchone()[0]


def insert_component_source_evidence(
    cursor,
    product_component_id: str,
    source_type: str,
    tool_run_id: Optional[str],
    artifact_id: Optional[str],
    raw_component_ref: Optional[str],
    raw_name: Optional[str],
    raw_version: Optional[str],
    raw_purl: Optional[str],
    raw_cpe: Optional[str],
    evidence_path: Optional[str],
    confidence: float,
) -> str:
    cursor.execute(
        """
        INSERT INTO component_source_evidence (
            product_component_id,
            source_type,
            tool_run_id,
            artifact_id,
            raw_component_ref,
            raw_name,
            raw_version,
            raw_purl,
            raw_cpe,
            evidence_path,
            confidence
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            product_component_id,
            source_type,
            tool_run_id,
            artifact_id,
            raw_component_ref,
            raw_name,
            raw_version,
            raw_purl,
            raw_cpe,
            evidence_path,
            confidence,
        ),
    )
    return cursor.fetchone()[0]
