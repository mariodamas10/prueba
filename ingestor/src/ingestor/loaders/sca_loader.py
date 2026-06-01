from __future__ import annotations

from typing import Optional


def insert_sca_finding(
    cursor,
    tool_run_id: str,
    product_component_id: str,
    vulnerability_id: str,
    source_evidence_id: Optional[str],
    match_type: str,
    reported_severity: str,
    detection_phase: str,
    product_impact: bool,
    fix_available: bool,
    fix_versions: Optional[str],
    evidence: Optional[str],
    fingerprint: Optional[str] = None,
    fingerprint_algorithm: Optional[str] = None,
    status: str = "new",
) -> str:
    cursor.execute(
        """
        INSERT INTO sca_finding (
            tool_run_id,
            product_component_id,
            vulnerability_id,
            source_evidence_id,
            match_type,
            reported_severity,
            detection_phase,
            product_impact,
            fix_available,
            fix_versions,
            fingerprint,
            fingerprint_algorithm,
            status,
            evidence
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            tool_run_id,
            product_component_id,
            vulnerability_id,
            source_evidence_id,
            match_type,
            reported_severity,
            detection_phase,
            product_impact,
            fix_available,
            fix_versions,
            fingerprint,
            fingerprint_algorithm,
            status,
            evidence,
        ),
    )
    return cursor.fetchone()[0]
