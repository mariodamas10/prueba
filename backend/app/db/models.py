"""Mapeo ORM del esquema relacional v4.5.

Los modelos reflejan tablas ya creadas por `schema_v45.sql`; el backend no
ejecuta migraciones ni crea tipos. Los ENUM se declaran con `create_type=False`
para consultar un esquema gestionado externamente por el proceso de despliegue.
"""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from sqlalchemy import BigInteger, Boolean, CHAR, ForeignKey, Integer, Numeric, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import ENUM, JSONB, UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import String


EXECUTION_TYPES = ("ci_pipeline", "offline_reanalysis", "manual_probe")
EXECUTION_STATUSES = (
    "queued",
    "running",
    "success",
    "failed",
    "unstable",
    "skipped",
    "canceled",
    "timeout",
)
FINDING_STATUSES = (
    "new",
    "unreviewed",
    "confirmed",
    "false_positive",
    "accepted_risk",
    "fixed",
)
SECURITY_CONTROL_STATUSES = (
    "fulfilled",
    "partial",
    "not_fulfilled",
    "not_evaluated",
    "not_applicable",
)
REVIEW_STATUSES = ("auto_accepted", "needs_review", "reviewed", "rejected")
ARTIFACT_TYPES = (
    "binary",
    "sbom",
    "sarif",
    "json",
    "html_report",
    "log",
    "corpus",
    "crash_report",
    "text_report",
    "firmware_archive",
    "emba_report",
    "other",
)
DETECTION_PHASES = ("source", "sbom", "vendoring", "firmware", "unknown")
SOURCE_TYPES = ("syft_sbom", "emba_sbom", "manual_manifest", "manual_review", "external", "other")
COMPONENT_ROLES = (
    "product_dependency",
    "optional_dependency",
    "dev_dependency",
    "transitive_dependency",
    "runtime_dependency",
    "build_tool",
    "unknown",
)
PLATFORM_TYPES = ("linux_embedded", "bare_metal", "rtos", "firmware_like", "other")
BUNDLE_STATUSES = ("generated", "imported", "active", "expired", "rejected", "archived")
SEVERITY_LEVELS = ("critical", "high", "medium", "low", "info", "negligible", "unknown")


execution_type_enum = ENUM(*EXECUTION_TYPES, name="execution_type", create_type=False)
execution_status_enum = ENUM(*EXECUTION_STATUSES, name="execution_status", create_type=False)
finding_status_enum = ENUM(*FINDING_STATUSES, name="finding_status", create_type=False)
security_control_status_enum = ENUM(
    *SECURITY_CONTROL_STATUSES,
    name="security_control_status",
    create_type=False,
)
review_status_enum = ENUM(*REVIEW_STATUSES, name="review_status", create_type=False)
artifact_type_enum = ENUM(*ARTIFACT_TYPES, name="artifact_type", create_type=False)
detection_phase_enum = ENUM(*DETECTION_PHASES, name="detection_phase", create_type=False)
source_type_enum = ENUM(*SOURCE_TYPES, name="source_type", create_type=False)
component_role_enum = ENUM(*COMPONENT_ROLES, name="component_role", create_type=False)
platform_type_enum = ENUM(*PLATFORM_TYPES, name="platform_type", create_type=False)
bundle_status_enum = ENUM(*BUNDLE_STATUSES, name="bundle_status", create_type=False)
severity_level_enum = ENUM(*SEVERITY_LEVELS, name="severity_level", create_type=False)


class Base(DeclarativeBase):
    """Clase base declarativa común para todos los modelos ORM."""

    pass


class Project(Base):
    __tablename__ = "project"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    repo_url: Mapped[str | None] = mapped_column(Text)
    language: Mapped[str] = mapped_column(String(80), nullable=False)
    platform_type: Mapped[str] = mapped_column(platform_type_enum, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(nullable=False)
    updated_at: Mapped[datetime] = mapped_column(nullable=False)

    executions: Mapped[list[AnalysisExecution]] = relationship(back_populates="project")
    manual_components: Mapped[list[ManualComponent]] = relationship(back_populates="project")
    security_control_assessments: Mapped[list[SecurityControlManualAssessment]] = relationship(
        back_populates="project"
    )


class VulnerabilityBundle(Base):
    __tablename__ = "vulnerability_bundle"
    __table_args__ = (
        UniqueConstraint(
            "bundle_name",
            "bundle_version",
            name="uq_vulnerability_bundle_identity",
        ),
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    bundle_name: Mapped[str] = mapped_column(String(200), nullable=False)
    bundle_version: Mapped[str] = mapped_column(String(120), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(nullable=False)
    imported_at: Mapped[datetime | None]
    valid_until: Mapped[datetime | None]
    sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    signature_verified: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status: Mapped[str] = mapped_column(bundle_status_enum, nullable=False)
    source_host_label: Mapped[str] = mapped_column(String(120), nullable=False)
    import_method: Mapped[str | None] = mapped_column(String(120))
    metadata_path: Mapped[str | None] = mapped_column(Text)
    nvd_context_path: Mapped[str | None] = mapped_column(Text)
    nvd_context_sha256: Mapped[str | None] = mapped_column(CHAR(64))
    notes: Mapped[str | None] = mapped_column(Text)

    executions: Mapped[list[AnalysisExecution]] = relationship(back_populates="vulnerability_bundle")


class AnalysisExecution(Base):
    __tablename__ = "analysis_execution"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    project_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("project.id", ondelete="CASCADE"),
        nullable=False,
    )
    vulnerability_bundle_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("vulnerability_bundle.id", ondelete="SET NULL"),
    )
    execution_type: Mapped[str] = mapped_column(execution_type_enum, nullable=False)
    pipeline_id: Mapped[str | None] = mapped_column(String(120))
    build_number: Mapped[int | None] = mapped_column(Integer)
    source_pipeline_id: Mapped[str | None] = mapped_column(String(120))
    source_build_number: Mapped[int | None] = mapped_column(Integer)
    branch: Mapped[str | None] = mapped_column(String(160))
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    started_at: Mapped[datetime] = mapped_column(nullable=False)
    finished_at: Mapped[datetime | None]
    status: Mapped[str] = mapped_column(execution_status_enum, nullable=False)
    trigger_type: Mapped[str | None] = mapped_column(String(80))
    notes: Mapped[str | None] = mapped_column(Text)

    project: Mapped[Project] = relationship(back_populates="executions")
    vulnerability_bundle: Mapped[VulnerabilityBundle | None] = relationship(back_populates="executions")
    tool_runs: Mapped[list[ToolRun]] = relationship(back_populates="execution")
    components: Mapped[list[ProductComponent]] = relationship(back_populates="execution")


class ToolRun(Base):
    __tablename__ = "tool_run"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    execution_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("analysis_execution.id", ondelete="CASCADE"),
        nullable=False,
    )
    tool_name: Mapped[str] = mapped_column(String(120), nullable=False)
    tool_version: Mapped[str] = mapped_column(String(120), nullable=False)
    started_at: Mapped[datetime] = mapped_column(nullable=False)
    finished_at: Mapped[datetime | None]
    exit_code: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(execution_status_enum, nullable=False)
    config_hash: Mapped[str | None] = mapped_column(CHAR(64))
    command_summary: Mapped[str | None] = mapped_column(Text)

    execution: Mapped[AnalysisExecution] = relationship(back_populates="tool_runs")
    artifacts: Mapped[list[Artifact]] = relationship(back_populates="tool_run")
    sast_findings: Mapped[list[SastFinding]] = relationship(back_populates="tool_run")
    sca_findings: Mapped[list[ScaFinding]] = relationship(back_populates="tool_run")
    secret_findings: Mapped[list[SecretFinding]] = relationship(back_populates="tool_run")


class Artifact(Base):
    __tablename__ = "artifact"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    tool_run_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tool_run.id", ondelete="CASCADE"),
        nullable=False,
    )
    artifact_type: Mapped[str] = mapped_column(artifact_type_enum, nullable=False)
    logical_name: Mapped[str] = mapped_column(String(200), nullable=False)
    storage_uri: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str | None] = mapped_column(CHAR(64))
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    evidence: Mapped[dict[str, Any] | None] = mapped_column(JSONB, deferred=True)
    retention_policy: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[datetime] = mapped_column(nullable=False)

    tool_run: Mapped[ToolRun] = relationship(back_populates="artifacts")


class ProductComponent(Base):
    __tablename__ = "product_component"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    execution_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("analysis_execution.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(220), nullable=False)
    version: Mapped[str | None] = mapped_column(String(120))
    purl: Mapped[str | None] = mapped_column(Text)
    cpe: Mapped[str | None] = mapped_column(Text)
    component_role: Mapped[str] = mapped_column(component_role_enum, nullable=False)
    included_in_product_build: Mapped[bool] = mapped_column(Boolean, nullable=False)
    included_in_runtime_artifact: Mapped[bool] = mapped_column(Boolean, nullable=False)
    confidence: Mapped[Decimal] = mapped_column(Numeric(5, 2), nullable=False)
    manually_reviewed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    review_status: Mapped[str] = mapped_column(review_status_enum, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text)

    execution: Mapped[AnalysisExecution] = relationship(back_populates="components")
    source_evidence: Mapped[list[ComponentSourceEvidence]] = relationship(back_populates="component")
    sca_findings: Mapped[list[ScaFinding]] = relationship(back_populates="component")


class ComponentSourceEvidence(Base):
    __tablename__ = "component_source_evidence"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    product_component_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("product_component.id", ondelete="CASCADE"),
        nullable=False,
    )
    source_type: Mapped[str] = mapped_column(source_type_enum, nullable=False)
    tool_run_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tool_run.id", ondelete="SET NULL"),
    )
    artifact_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("artifact.id", ondelete="SET NULL"),
    )
    raw_component_ref: Mapped[str | None] = mapped_column(Text)
    raw_name: Mapped[str | None] = mapped_column(String(220))
    raw_version: Mapped[str | None] = mapped_column(String(120))
    raw_purl: Mapped[str | None] = mapped_column(Text)
    raw_cpe: Mapped[str | None] = mapped_column(Text)
    evidence_path: Mapped[str | None] = mapped_column(Text)
    confidence: Mapped[Decimal] = mapped_column(Numeric(5, 2), nullable=False)

    component: Mapped[ProductComponent] = relationship(back_populates="source_evidence")


class ManualComponent(Base):
    __tablename__ = "manual_component"
    __table_args__ = (
        UniqueConstraint("project_id", "identity_hash", name="uq_manual_component_project_identity_hash"),
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    project_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("project.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(220), nullable=False)
    version: Mapped[str | None] = mapped_column(String(120))
    purl: Mapped[str | None] = mapped_column(Text)
    cpe: Mapped[str | None] = mapped_column(Text)
    identity_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    component_role: Mapped[str] = mapped_column(component_role_enum, nullable=False)
    included_in_product_build: Mapped[bool] = mapped_column(Boolean, nullable=False)
    included_in_runtime_artifact: Mapped[bool] = mapped_column(Boolean, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(nullable=False)
    updated_at: Mapped[datetime] = mapped_column(nullable=False)

    project: Mapped[Project] = relationship(back_populates="manual_components")


class SecurityControlManualAssessment(Base):
    __tablename__ = "security_control_manual_assessment"
    __table_args__ = (
        UniqueConstraint(
            "project_id",
            "catalog_version",
            "control_id",
            name="uq_security_control_manual_assessment",
        ),
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    project_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("project.id", ondelete="CASCADE"),
        nullable=False,
    )
    catalog_version: Mapped[str] = mapped_column(String(40), nullable=False)
    control_id: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(security_control_status_enum, nullable=False)
    reviewer_comment: Mapped[str | None] = mapped_column(Text)
    reviewed_by: Mapped[str | None] = mapped_column(String(160))
    reviewed_at: Mapped[datetime] = mapped_column(nullable=False)
    created_at: Mapped[datetime] = mapped_column(nullable=False)
    updated_at: Mapped[datetime] = mapped_column(nullable=False)

    project: Mapped[Project] = relationship(back_populates="security_control_assessments")


class Vulnerability(Base):
    __tablename__ = "vulnerability"
    __table_args__ = (UniqueConstraint("source", "vulnerability_id", name="uq_vulnerability"),)

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    vulnerability_id: Mapped[str] = mapped_column(String(100), nullable=False)
    source: Mapped[str] = mapped_column(String(80), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    base_severity: Mapped[str] = mapped_column(severity_level_enum, nullable=False)
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    cvss_vector: Mapped[str | None] = mapped_column(Text)
    epss_score: Mapped[Decimal | None] = mapped_column(Numeric(7, 5))
    epss_percentile: Mapped[Decimal | None] = mapped_column(Numeric(7, 5))
    cwe_ids: Mapped[str | None] = mapped_column(Text)
    data_source_url: Mapped[str | None] = mapped_column(Text)
    reference_urls: Mapped[Any | None] = mapped_column(JSONB)
    risk_score: Mapped[Decimal | None] = mapped_column(Numeric(10, 5))

    sca_findings: Mapped[list[ScaFinding]] = relationship(back_populates="vulnerability")


class ScaFinding(Base):
    __tablename__ = "sca_finding"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    tool_run_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tool_run.id", ondelete="CASCADE"),
        nullable=False,
    )
    product_component_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("product_component.id", ondelete="CASCADE"),
        nullable=False,
    )
    vulnerability_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("vulnerability.id", ondelete="CASCADE"),
        nullable=False,
    )
    source_evidence_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("component_source_evidence.id", ondelete="SET NULL"),
    )
    match_type: Mapped[str] = mapped_column(String(120), nullable=False)
    reported_severity: Mapped[str] = mapped_column(severity_level_enum, nullable=False)
    detection_phase: Mapped[str] = mapped_column(detection_phase_enum, nullable=False)
    product_impact: Mapped[bool] = mapped_column(Boolean, nullable=False)
    fix_available: Mapped[bool] = mapped_column(Boolean, nullable=False)
    fix_versions: Mapped[str | None] = mapped_column(Text)
    fingerprint: Mapped[str | None] = mapped_column(CHAR(64))
    fingerprint_algorithm: Mapped[str | None] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(finding_status_enum, nullable=False)
    scanner_evidence: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB)

    tool_run: Mapped[ToolRun] = relationship(back_populates="sca_findings")
    component: Mapped[ProductComponent] = relationship(back_populates="sca_findings")
    vulnerability: Mapped[Vulnerability] = relationship(back_populates="sca_findings")
    source_evidence: Mapped[ComponentSourceEvidence | None] = relationship()


class SastFinding(Base):
    __tablename__ = "sast_finding"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    tool_run_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tool_run.id", ondelete="CASCADE"),
        nullable=False,
    )
    rule_id: Mapped[str] = mapped_column(String(200), nullable=False)
    rule_name: Mapped[str] = mapped_column(String(200), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(severity_level_enum, nullable=False)
    security_severity: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    precision: Mapped[str | None] = mapped_column(String(80))
    category: Mapped[str | None] = mapped_column(String(120))
    cwe_ids: Mapped[str | None] = mapped_column(Text)
    fingerprint: Mapped[str | None] = mapped_column(CHAR(64))
    fingerprint_algorithm: Mapped[str | None] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(finding_status_enum, nullable=False)

    tool_run: Mapped[ToolRun] = relationship(back_populates="sast_findings")
    locations: Mapped[list[SastFindingLocation]] = relationship(back_populates="finding")


class SastFindingLocation(Base):
    __tablename__ = "sast_finding_location"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    finding_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("sast_finding.id", ondelete="CASCADE"),
        nullable=False,
    )
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int | None] = mapped_column(Integer)
    start_column: Mapped[int | None] = mapped_column(Integer)
    end_column: Mapped[int | None] = mapped_column(Integer)
    function_name: Mapped[str | None] = mapped_column(String(200))
    message: Mapped[str | None] = mapped_column(Text)

    finding: Mapped[SastFinding] = relationship(back_populates="locations")


class AiRecommendation(Base):
    __tablename__ = "ai_recommendation"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    finding_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("sast_finding.id", ondelete="CASCADE"),
        nullable=False,
    )
    location_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("sast_finding_location.id", ondelete="CASCADE"),
        nullable=False,
    )
    model_name: Mapped[str] = mapped_column(String(200), nullable=False)
    prompt_version: Mapped[str] = mapped_column(String(80), nullable=False)
    source_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    recommendation: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    input_tokens: Mapped[int | None] = mapped_column(Integer)
    output_tokens: Mapped[int | None] = mapped_column(Integer)
    total_duration_ms: Mapped[int | None] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(nullable=False)


class AiTriageAssessment(Base):
    __tablename__ = "ai_triage_assessment"
    __table_args__ = (
        UniqueConstraint(
            "project_id",
            "fingerprint",
            "context_sha256",
            "model_name",
            "prompt_version",
            name="uq_ai_triage_assessment_context",
        ),
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    project_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("project.id", ondelete="CASCADE"),
        nullable=False,
    )
    fingerprint: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    sca_finding_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("sca_finding.id", ondelete="SET NULL"),
    )
    vulnerability_bundle_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("vulnerability_bundle.id", ondelete="SET NULL"),
    )
    model_name: Mapped[str] = mapped_column(String(200), nullable=False)
    prompt_version: Mapped[str] = mapped_column(String(80), nullable=False)
    context_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    context_snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    assessment: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    input_tokens: Mapped[int | None] = mapped_column(Integer)
    output_tokens: Mapped[int | None] = mapped_column(Integer)
    total_duration_ms: Mapped[int | None] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(nullable=False)


class FindingTriage(Base):
    __tablename__ = "finding_triage"
    __table_args__ = (
        UniqueConstraint(
            "project_id",
            "finding_type",
            "fingerprint",
            name="uq_finding_triage_identity",
        ),
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    project_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("project.id", ondelete="CASCADE"),
        nullable=False,
    )
    finding_type: Mapped[str] = mapped_column(String(40), nullable=False)
    fingerprint: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    status: Mapped[str] = mapped_column(finding_status_enum, nullable=False)
    comment: Mapped[str | None] = mapped_column(Text)
    reviewed_by: Mapped[str | None] = mapped_column(String(160))
    reviewed_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(nullable=False)
    updated_at: Mapped[datetime] = mapped_column(nullable=False)


class ComplianceFinding(Base):
    __tablename__ = "compliance_finding"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    tool_run_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tool_run.id", ondelete="CASCADE"),
        nullable=False,
    )
    standard: Mapped[str] = mapped_column(String(120), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(160), nullable=False)
    rule_name: Mapped[str] = mapped_column(String(220), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(severity_level_enum, nullable=False)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(finding_status_enum, nullable=False)


class SecretFinding(Base):
    __tablename__ = "secret_finding"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    tool_run_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tool_run.id", ondelete="CASCADE"),
        nullable=False,
    )
    detector: Mapped[str] = mapped_column(String(120), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int | None] = mapped_column(Integer)
    fingerprint: Mapped[str | None] = mapped_column(CHAR(64))
    fingerprint_algorithm: Mapped[str | None] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(finding_status_enum, nullable=False)

    tool_run: Mapped[ToolRun] = relationship(back_populates="secret_findings")


class FuzzingResult(Base):
    __tablename__ = "fuzzing_result"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    tool_run_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tool_run.id", ondelete="CASCADE"),
        nullable=False,
    )
    harness_name: Mapped[str] = mapped_column(String(200), nullable=False)
    corpus_count: Mapped[int] = mapped_column(Integer, nullable=False)
    persistent_corpus_used: Mapped[bool] = mapped_column(Boolean, nullable=False)
    persistent_synced: Mapped[bool] = mapped_column(Boolean, nullable=False)
    execs_total: Mapped[int] = mapped_column(BigInteger, nullable=False)
    execs_per_sec: Mapped[Decimal | None] = mapped_column(Numeric(12, 2))
    coverage_units: Mapped[int | None] = mapped_column(Integer)
    peak_rss_mb: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(execution_status_enum, nullable=False)

    crashes: Mapped[list[FuzzingCrash]] = relationship(back_populates="fuzzing_result")


class FuzzingCrash(Base):
    __tablename__ = "fuzzing_crash"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    fuzzing_result_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("fuzzing_result.id", ondelete="CASCADE"),
        nullable=False,
    )
    crash_artifact_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("artifact.id", ondelete="SET NULL"),
    )
    signal: Mapped[str | None] = mapped_column(String(80))
    sanitizer: Mapped[str | None] = mapped_column(String(120))
    crash_type: Mapped[str] = mapped_column(String(160), nullable=False)
    stacktrace_hash: Mapped[str | None] = mapped_column(CHAR(64))
    status: Mapped[str] = mapped_column(finding_status_enum, nullable=False)

    fuzzing_result: Mapped[FuzzingResult] = relationship(back_populates="crashes")


class FirmwareAnalysisResult(Base):
    __tablename__ = "firmware_analysis_result"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    tool_run_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tool_run.id", ondelete="CASCADE"),
        nullable=False,
    )
    firmware_artifact_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("artifact.id", ondelete="RESTRICT"),
        nullable=False,
    )
    target_type: Mapped[str] = mapped_column(String(80), nullable=False)
    modules_executed: Mapped[int | None] = mapped_column(Integer)
    findings_count: Mapped[int | None] = mapped_column(Integer)
    cve_binary_tool_used: Mapped[bool] = mapped_column(Boolean, nullable=False)
    sbom_generated: Mapped[bool] = mapped_column(Boolean, nullable=False)


class HardeningResult(Base):
    __tablename__ = "hardening_result"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    tool_run_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tool_run.id", ondelete="CASCADE"),
        nullable=False,
    )
    artifact_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("artifact.id", ondelete="RESTRICT"),
        nullable=False,
    )
    binary_path: Mapped[str] = mapped_column(Text, nullable=False)
    arch: Mapped[str] = mapped_column(String(80), nullable=False)
    nx: Mapped[bool] = mapped_column(Boolean, nullable=False)
    pie: Mapped[bool] = mapped_column(Boolean, nullable=False)
    relro: Mapped[str] = mapped_column(String(80), nullable=False)
    canary: Mapped[bool] = mapped_column(Boolean, nullable=False)
    fortify_source: Mapped[bool] = mapped_column(Boolean, nullable=False)
    stripped: Mapped[bool] = mapped_column(Boolean, nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
