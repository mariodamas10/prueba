"""Parser de resultados libFuzzer.

Extrae métricas operativas y señales de crash desde directorios por harness. El
parser tolera ausencia de ficheros parciales para reflejar ejecuciones fallidas o
interrumpidas sin invalidar el resto de la ingesta.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Optional

from ..filesystem import read_text
from ..models import NormalizedFuzzingCrash, NormalizedFuzzingResult

logger = logging.getLogger(__name__)

RE_EXECS_TOTAL = re.compile(r"execs[_ ]?total[:=]\s*(\d+)", re.IGNORECASE)
RE_EXECS_PER_SEC = re.compile(r"execs?[/ ]?s[:=]\s*([0-9.]+)", re.IGNORECASE)
RE_COVERAGE = re.compile(r"(?:coverage|cov)[:=]\s*(\d+)", re.IGNORECASE)
RE_CORPUS = re.compile(r"(?:corpus|corp)[:=]\s*(\d+)", re.IGNORECASE)
RE_RSS = re.compile(r"rss[:=]\s*(\d+)\s*mb", re.IGNORECASE)
RE_STAT_EXECS_TOTAL = re.compile(r"stat::number_of_executed_units:\s*(\d+)", re.IGNORECASE)
RE_STAT_EXECS_PER_SEC = re.compile(r"stat::average_exec_per_sec:\s*([0-9.]+)", re.IGNORECASE)
RE_STAT_COVERAGE = re.compile(r"stat::new_units_added:\s*(\d+)", re.IGNORECASE)
RE_STAT_RSS = re.compile(r"stat::peak_rss_mb:\s*(\d+)", re.IGNORECASE)
RE_STAT_CORPUS = re.compile(r"stat::corpus_size:\s*(\d+)", re.IGNORECASE)
RE_DONE_RUNS = re.compile(r"done\s+(\d+)\s+runs?\s+in\s+(\d+)\s+second", re.IGNORECASE)
RE_SANITIZE_FLAG = re.compile(r"(?:^|[\s;])(?:-f)?sanitizers?\s*[:=]\s*([a-z0-9_,+-]+)", re.IGNORECASE)
RE_FSANITIZE_FLAG = re.compile(r"-fsanitize=([a-z0-9_,+-]+)", re.IGNORECASE)
RE_ASAN_OPTIONS = re.compile(r"^\s*asan_options\s*:", re.IGNORECASE | re.MULTILINE)
RE_UBSAN_OPTIONS = re.compile(r"^\s*ubsan_options\s*:", re.IGNORECASE | re.MULTILINE)
RE_MSAN_OPTIONS = re.compile(r"^\s*msan_options\s*:", re.IGNORECASE | re.MULTILINE)

CRASH_PATTERNS = [
    re.compile(r"addresssanitizer", re.IGNORECASE),
    re.compile(r"undefinedbehaviorsanitizer", re.IGNORECASE),
    re.compile(r"memorysanitizer", re.IGNORECASE),
    re.compile(r"sigsegv|segv", re.IGNORECASE),
    re.compile(r"sigabrt|abrt", re.IGNORECASE),
]

SANITIZER_LABELS = {
    "address": "address",
    "asan": "address",
    "addresssanitizer": "address",
    "undefined": "undefined",
    "ubsan": "undefined",
    "undefinedbehaviorsanitizer": "undefined",
    "memory": "memory",
    "msan": "memory",
    "memorysanitizer": "memory",
}


def parse_libfuzzer(
    base_dir: Path, tool_name: str = "libfuzzer"
) -> tuple[list[NormalizedFuzzingResult], list[NormalizedFuzzingCrash]]:
    """Parsea campañas libFuzzer organizadas por harness.

    Args:
        base_dir: Directorio que contiene subdirectorios de harness.
        tool_name: Nombre lógico de herramienta.

    Returns:
        Tupla con resultados agregados por harness y crashes detectados.

    Notes:
        El contrato admite entradas incompletas: si falta `metadata.txt` o
        `run.log`, se usan valores por defecto y se conserva el estado inferido
        desde `exit_code.txt` cuando existe.
    """
    results: list[NormalizedFuzzingResult] = []
    crashes: list[NormalizedFuzzingCrash] = []

    if not base_dir.exists() or not base_dir.is_dir():
        return results, crashes

    for harness_dir in sorted([p for p in base_dir.iterdir() if p.is_dir()]):
        harness_name = harness_dir.name
        metadata = _parse_metadata(harness_dir / "metadata.txt")
        exit_code = _parse_exit_code(harness_dir / "exit_code.txt")
        log_text = read_text(harness_dir / "run.log") or ""

        log_metrics, log_crashes = _parse_run_log(log_text)
        merged = {**metadata, **log_metrics}

        status = _resolve_status(exit_code, log_text)
        results.append(
            NormalizedFuzzingResult(
                tool_name=tool_name,
                harness_name=harness_name,
                corpus_count=merged.get("corpus_count", 0),
                execs_total=merged.get("execs_total", 0),
                execs_per_sec=merged.get("execs_per_sec"),
                coverage_units=merged.get("coverage_units"),
                peak_rss_mb=merged.get("peak_rss_mb"),
                status=status,
                persistent_corpus_used=merged.get("persistent_corpus_used", False),
                persistent_synced=merged.get("persistent_synced", False),
            )
        )

        if log_crashes:
            for crash in log_crashes:
                crashes.append(
                    NormalizedFuzzingCrash(
                        harness_name=harness_name,
                        crash_type=crash,
                        signal=_extract_signal(crash),
                        sanitizer=_extract_sanitizer(crash),
                        stacktrace_hash=None,
                    )
                )

    return results, crashes


def detect_libfuzzer_sanitizers(base_dir: Path) -> tuple[str, ...]:
    """Detecta sanitizers configurados a partir de metadata y logs.

    Args:
        base_dir: Directorio raíz de campañas libFuzzer.

    Returns:
        Sanitizers normalizados en orden estable: address, undefined, memory.
    """
    detected: set[str] = set()
    if not base_dir.exists() or not base_dir.is_dir():
        return ()

    for harness_dir in sorted(path for path in base_dir.iterdir() if path.is_dir()):
        for filename in ("metadata.txt", "run.log"):
            detected.update(_extract_configured_sanitizers(read_text(harness_dir / filename) or ""))

    ordered = ("address", "undefined", "memory")
    return tuple(sanitizer for sanitizer in ordered if sanitizer in detected)


def _extract_configured_sanitizers(text: str) -> set[str]:
    lowered = text.lower()
    detected: set[str] = set()

    runtime_options = (
        (RE_ASAN_OPTIONS, "address"),
        (RE_UBSAN_OPTIONS, "undefined"),
        (RE_MSAN_OPTIONS, "memory"),
    )
    for pattern, sanitizer in runtime_options:
        if pattern.search(text):
            detected.add(sanitizer)

    for pattern in (RE_SANITIZE_FLAG, RE_FSANITIZE_FLAG):
        for match in pattern.finditer(lowered):
            for token in re.split(r"[,+\s]+", match.group(1)):
                normalized = SANITIZER_LABELS.get(token.strip())
                if normalized:
                    detected.add(normalized)

    for token, normalized in SANITIZER_LABELS.items():
        if token in lowered:
            detected.add(normalized)

    return detected


def _parse_metadata(path: Path) -> dict[str, Optional[float | bool]]:
    text = read_text(path) or ""
    metrics: dict[str, Optional[float | bool]] = {}
    for line in text.splitlines():
        key, value = _split_kv(line)
        if not key or value is None:
            continue
        if key == "corpus_count":
            metrics["corpus_count"] = int(value)
        if key == "execs_total":
            metrics["execs_total"] = int(value)
        if key == "execs_per_sec":
            metrics["execs_per_sec"] = float(value)
        if key in {"coverage", "coverage_units"}:
            metrics["coverage_units"] = int(value)
        if key in {"peak_rss_mb", "peak_rss"}:
            metrics["peak_rss_mb"] = int(value)
        if key in {"persistent_synced", "persistent_corpus_used"}:
            metrics[key] = _parse_bool(value)
        if key == "persistent_entries_merged":
            merged_entries = int(value)
            metrics["persistent_corpus_used"] = bool(metrics.get("persistent_corpus_used")) or merged_entries > 0
    return metrics


def _split_kv(line: str) -> tuple[Optional[str], Optional[str]]:
    if ":" in line:
        key, value = line.split(":", 1)
    elif "=" in line:
        key, value = line.split("=", 1)
    else:
        return None, None
    key = key.strip().lower()
    value = value.strip()
    return key, value if value else None


def _parse_exit_code(path: Path) -> Optional[int]:
    text = read_text(path)
    if not text:
        return None
    stripped = text.strip()
    return int(stripped) if stripped.isdigit() else None


def _parse_run_log(text: str) -> tuple[dict[str, Optional[float]], list[str]]:
    metrics: dict[str, Optional[float]] = {}
    crash_lines: list[str] = []
    for line in text.splitlines():
        match = RE_EXECS_TOTAL.search(line)
        if match:
            metrics["execs_total"] = int(match.group(1))
        match = RE_EXECS_PER_SEC.search(line)
        if match:
            metrics["execs_per_sec"] = float(match.group(1))
        match = RE_COVERAGE.search(line)
        if match:
            metrics["coverage_units"] = int(match.group(1))
        match = RE_CORPUS.search(line)
        if match:
            metrics["corpus_count"] = int(match.group(1))
        match = RE_RSS.search(line)
        if match:
            metrics["peak_rss_mb"] = int(match.group(1))

        match = RE_STAT_EXECS_TOTAL.search(line)
        if match:
            metrics["execs_total"] = int(match.group(1))
        match = RE_STAT_EXECS_PER_SEC.search(line)
        if match:
            metrics["execs_per_sec"] = float(match.group(1))
        match = RE_STAT_COVERAGE.search(line)
        if match:
            metrics["coverage_units"] = int(match.group(1))
        match = RE_STAT_RSS.search(line)
        if match:
            metrics["peak_rss_mb"] = int(match.group(1))
        match = RE_STAT_CORPUS.search(line)
        if match:
            metrics["corpus_count"] = int(match.group(1))
        match = RE_DONE_RUNS.search(line)
        if match and "execs_total" not in metrics:
            runs = int(match.group(1))
            seconds = int(match.group(2))
            metrics["execs_total"] = runs
            if seconds > 0:
                metrics["execs_per_sec"] = runs / seconds

        for pattern in CRASH_PATTERNS:
            if pattern.search(line):
                crash_lines.append(line.strip())
                break

    return metrics, crash_lines


def _resolve_status(exit_code: Optional[int], log_text: str) -> str:
    if exit_code == 0:
        return "success"
    if "timeout" in log_text.lower():
        return "timeout"
    return "failed"


def _extract_signal(text: str) -> Optional[str]:
    lowered = text.lower()
    if "sigsegv" in lowered or "segv" in lowered:
        return "SIGSEGV"
    if "sigabrt" in lowered or "abrt" in lowered:
        return "SIGABRT"
    return None


def _extract_sanitizer(text: str) -> Optional[str]:
    lowered = text.lower()
    if "addresssanitizer" in lowered:
        return "AddressSanitizer"
    if "undefinedbehaviorsanitizer" in lowered:
        return "UndefinedBehaviorSanitizer"
    if "memorysanitizer" in lowered:
        return "MemorySanitizer"
    return None


def _parse_bool(value: str) -> bool:
    lowered = value.strip().lower()
    return lowered in {"true", "yes", "1"}
