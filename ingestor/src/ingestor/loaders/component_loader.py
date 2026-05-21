from __future__ import annotations

from typing import Optional


def _find_existing_product_component(
    cursor,
    execution_id: str,
    name: str,
    version: Optional[str],
    purl: Optional[str],
    cpe: Optional[str],
) -> Optional[str]:
    if purl:
        cursor.execute(
            """
            SELECT id
            FROM product_component
            WHERE execution_id = %s
              AND purl = %s
            LIMIT 1
            """,
            (execution_id, purl),
        )
        row = cursor.fetchone()
        if row:
            return row[0]

    if cpe:
        cursor.execute(
            """
            SELECT id
            FROM product_component
            WHERE execution_id = %s
              AND cpe = %s
            LIMIT 1
            """,
            (execution_id, cpe),
        )
        row = cursor.fetchone()
        if row:
            return row[0]

    cursor.execute(
        """
        SELECT id
        FROM product_component
        WHERE execution_id = %s
          AND name = %s
          AND COALESCE(version, '') = COALESCE(%s, '')
        LIMIT 1
        """,
        (execution_id, name, version),
    )
    row = cursor.fetchone()
    if row:
        return row[0]
    return None


def _enrich_existing_product_component(
    cursor,
    product_component_id: str,
    purl: Optional[str],
    cpe: Optional[str],
    included_in_product_build: bool,
    included_in_runtime_artifact: bool,
    confidence: float,
) -> None:
    cursor.execute(
        """
        UPDATE product_component
        SET
            purl = COALESCE(purl, %s),
            cpe = COALESCE(cpe, %s),
            confidence = GREATEST(confidence, %s),
            included_in_product_build = included_in_product_build OR %s,
            included_in_runtime_artifact = included_in_runtime_artifact OR %s
        WHERE id = %s
        """,
        (
            purl,
            cpe,
            confidence,
            included_in_product_build,
            included_in_runtime_artifact,
            product_component_id,
        ),
    )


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
    existing_id = _find_existing_product_component(
        cursor,
        execution_id=execution_id,
        name=name,
        version=version,
        purl=purl,
        cpe=cpe,
    )
    if existing_id:
        _enrich_existing_product_component(
            cursor,
            product_component_id=existing_id,
            purl=purl,
            cpe=cpe,
            included_in_product_build=included_in_product_build,
            included_in_runtime_artifact=included_in_runtime_artifact,
            confidence=confidence,
        )
        return existing_id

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
