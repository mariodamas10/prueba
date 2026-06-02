"""Modelos normalizados del proceso de ingesta.

Las dataclasses de este módulo definen el contrato interno entre parsers,
normalizadores y persistencia. Se mantienen independientes de PostgreSQL para
validarse en pruebas unitarias sin infraestructura externa.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

VALID_SEVERITIES = {
    "critical",
    "high",
    "medium",
    "low",
    "info",
    "negligible",
    "unknown",
}

VALID_DETECTION_PHASES = {
    "source",
    "sbom",
    "vendoring",
    "firmware",
    "unknown",
}

VALID_EXECUTION_STATUSES = {
    "queued",
    "running",
    "success",
    "failed",
    "unstable",
    "skipped",
    "canceled",
    "timeout",
}

VALID_REVIEW_STATUSES = {
    "auto_accepted",
    "needs_review",
    "reviewed",
    "rejected",
}

VALID_COMPONENT_ROLES = {
    "product_dependency",
    "optional_dependency",
    "dev_dependency",
    "transitive_dependency",
    "runtime_dependency",
    "build_tool",
    "unknown",
}


def _validate_enum(value: str, allowed: set[str], field_name: str, owner: str) -> None:
    """Valida valores normalizados antes de persistirlos."""
    if value not in allowed:
        raise ValueError(f"{owner}.{field_name} must be one of {sorted(allowed)}")


@dataclass(frozen=True)
class ArtifactSpec:
    run_key: str          # matches ToolRunPlan.run_key for DB lookup
    tool_name: str
    artifact_type: str
    logical_name: str
    path: str


@dataclass(frozen=True)
class ToolRunPlan:
    run_key: str          # unique per logical execution, e.g. "coverity/sast"
    tool_name: str
    tool_version: str
    status: str
    started_at: datetime
    finished_at: datetime
    exit_code: Optional[int] = None
    config_hash: Optional[str] = None
    command_summary: Optional[str] = None

    def __post_init__(self) -> None:
        _validate_enum(self.status, VALID_EXECUTION_STATUSES, "status", "ToolRunPlan")


@dataclass(frozen=True)
class NormalizedSastLocation:
    file_path: str
    start_line: int
    end_line: Optional[int] = None
    start_column: Optional[int] = None
    end_column: Optional[int] = None
    function_name: Optional[str] = None
    message: Optional[str] = None
    snippet: Optional[str] = None
    snippet_start_line: Optional[int] = None
    snippet_end_line: Optional[int] = None


@dataclass(frozen=True)
class NormalizedSastFinding:
    tool_name: str
    rule_id: str
    rule_name: str
    message: str
    severity: str
    security_severity: Optional[float] = None
    precision: Optional[str] = None
    category: Optional[str] = None
    cwe_ids: Optional[str] = None
    fingerprint: Optional[str] = None
    fingerprint_algorithm: Optional[str] = None
    locations: list[NormalizedSastLocation] = field(default_factory=list)
    run_key: str = ""

    def __post_init__(self) -> None:
        _validate_enum(self.severity, VALID_SEVERITIES, "severity", "NormalizedSastFinding")


@dataclass(frozen=True)
class NormalizedComplianceFinding:
    tool_name: str
    standard: str
    rule_id: str
    rule_name: str
    message: str
    severity: str
    file_path: str
    start_line: int
    run_key: str = ""

    def __post_init__(self) -> None:
        _validate_enum(self.severity, VALID_SEVERITIES, "severity", "NormalizedComplianceFinding")


@dataclass(frozen=True)
class NormalizedSecretFinding:
    tool_name: str
    detector: str
    rule_id: str
    description: Optional[str]
    file_path: str
    start_line: int
    end_line: Optional[int]
    fingerprint: Optional[str] = None
    fingerprint_algorithm: Optional[str] = None
    run_key: str = ""


@dataclass(frozen=True)
class RawComponent:
    raw_id: str
    name: Optional[str]
    version: Optional[str]
    purl: Optional[str]
    cpe: Optional[str]
    bom_ref: Optional[str]
    source_type: str
    tool_name: Optional[str]
    artifact_path: Optional[str]
    evidence_path: Optional[str]
    confidence: float = 0.8
    component_role: Optional[str] = None
    included_in_product_build: Optional[bool] = None
    included_in_runtime_artifact: Optional[bool] = None
    run_key: str = ""


@dataclass(frozen=True)
class ComponentEvidence:
    raw_id: str
    source_type: str
    tool_name: Optional[str]
    artifact_path: Optional[str]
    raw_component_ref: Optional[str]
    raw_name: Optional[str]
    raw_version: Optional[str]
    raw_purl: Optional[str]
    raw_cpe: Optional[str]
    evidence_path: Optional[str]
    confidence: float
    run_key: str = ""


@dataclass(frozen=True)
class NormalizedComponent:
    key: str
    name: str
    version: Optional[str]
    purl: Optional[str]
    cpe: Optional[str]
    component_role: str
    included_in_product_build: bool
    included_in_runtime_artifact: bool
    confidence: float
    review_status: str
    notes: Optional[str]
    evidences: list[ComponentEvidence] = field(default_factory=list)

    def __post_init__(self) -> None:
        _validate_enum(self.review_status, VALID_REVIEW_STATUSES, "review_status", "NormalizedComponent")
        _validate_enum(self.component_role, VALID_COMPONENT_ROLES, "component_role", "NormalizedComponent")


@dataclass(frozen=True)
class NormalizedComponentSet:
    components: dict[str, NormalizedComponent]
    raw_to_component_key: dict[str, str]


@dataclass(frozen=True)
class NormalizedVulnerability:
    vulnerability_id: str
    source: str
    description: Optional[str]
    base_severity: str
    cvss_score: Optional[float]
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    cwe_ids: Optional[str]
    data_source_url: Optional[str] = None
    reference_urls: Optional[tuple[str, ...]] = None
    risk_score: Optional[float] = None
    cvss_vector: Optional[str] = None

    def __post_init__(self) -> None:
        _validate_enum(self.base_severity, VALID_SEVERITIES, "base_severity", "NormalizedVulnerability")


@dataclass(frozen=True)
class NormalizedScaFinding:
    tool_name: str
    component_raw_id: str
    vulnerability_key: str
    match_type: str
    reported_severity: str
    detection_phase: str
    fix_available: bool
    fix_versions: Optional[str]
    evidence: Optional[str]
    source_evidence_raw_id: Optional[str] = None
    fingerprint: Optional[str] = None
    fingerprint_algorithm: Optional[str] = None
    run_key: str = ""

    def __post_init__(self) -> None:
        _validate_enum(self.reported_severity, VALID_SEVERITIES, "reported_severity", "NormalizedScaFinding")
        _validate_enum(self.detection_phase, VALID_DETECTION_PHASES, "detection_phase", "NormalizedScaFinding")


@dataclass(frozen=True)
class NormalizedFuzzingResult:
    tool_name: str
    harness_name: str
    corpus_count: int
    execs_total: int
    execs_per_sec: Optional[float]
    coverage_units: Optional[int]
    peak_rss_mb: Optional[int]
    status: str
    persistent_corpus_used: bool = False
    persistent_synced: bool = False
    run_key: str = ""

    def __post_init__(self) -> None:
        _validate_enum(self.status, VALID_EXECUTION_STATUSES, "status", "NormalizedFuzzingResult")


@dataclass(frozen=True)
class NormalizedFuzzingCrash:
    harness_name: str
    crash_type: str
    signal: Optional[str]
    sanitizer: Optional[str]
    stacktrace_hash: Optional[str]


@dataclass(frozen=True)
class NormalizedHardeningResult:
    tool_name: str
    binary_path: str
    arch: str
    nx: bool
    pie: bool
    relro: str
    canary: bool
    fortify_source: bool
    stripped: bool
    passed: bool
    artifact_path: Optional[str] = None
    run_key: str = ""


@dataclass(frozen=True)
class NormalizedFirmwareSummary:
    tool_name: str
    firmware_artifact_path: str
    target_type: str
    modules_executed: Optional[int]
    findings_count: Optional[int]
    cve_binary_tool_used: bool
    sbom_generated: bool
    run_key: str = ""


@dataclass(frozen=True)
class ParsedResults:
    tool_runs: list[ToolRunPlan]
    artifacts: list[ArtifactSpec]
    sast_findings: list[NormalizedSastFinding]
    compliance_findings: list[NormalizedComplianceFinding]
    secret_findings: list[NormalizedSecretFinding]
    raw_components: list[RawComponent]
    vulnerabilities: list[NormalizedVulnerability]
    sca_findings: list[NormalizedScaFinding]
    fuzzing_results: list[NormalizedFuzzingResult]
    fuzzing_crashes: list[NormalizedFuzzingCrash]
    hardening_results: list[NormalizedHardeningResult]
    firmware_summary: Optional[NormalizedFirmwareSummary]


@dataclass(frozen=True)
class IngestSummary:
    artifacts_detected: int
    components_detected: int
    vulnerabilities_detected: int
    sca_findings_detected: int
    sast_findings_detected: int
    compliance_findings_detected: int
    secret_findings_detected: int
    fuzzing_results_detected: int
    fuzzing_crashes_detected: int
    hardening_results_detected: int
    firmware_summary_detected: int
    execution_id: Optional[str] = None
    project_id: Optional[str] = None
