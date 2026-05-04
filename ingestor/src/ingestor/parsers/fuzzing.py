from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Optional

from ..filesystem import read_text
from ..models import NormalizedFuzzingCrash, NormalizedFuzzingResult

logger = logging.getLogger(__name__)

RE_EXECS_TOTAL = re.compile(r"execs[_ ]?total[:=]\s*(\d+)", re.IGNORECASE)
RE_EXECS_PER_SEC = re.compile(r"execs[/ ]?s[:=]\s*([0-9.]+)", re.IGNORECASE)
RE_COVERAGE = re.compile(r"(?:coverage|cov)[:=]\s*(\d+)", re.IGNORECASE)
RE_CORPUS = re.compile(r"(?:corpus|corp)[:=]\s*(\d+)", re.IGNORECASE)
RE_RSS = re.compile(r"rss[:=]\s*(\d+)\s*mb", re.IGNORECASE)

CRASH_PATTERNS = [
    re.compile(r"addresssanitizer", re.IGNORECASE),
    re.compile(r"undefinedbehaviorsanitizer", re.IGNORECASE),
    re.compile(r"memorysanitizer", re.IGNORECASE),
    re.compile(r"sigsegv|segv", re.IGNORECASE),
    re.compile(r"sigabrt|abrt", re.IGNORECASE),
]


def parse_libfuzzer(
    base_dir: Path, tool_name: str = "libfuzzer"
) -> tuple[list[NormalizedFuzzingResult], list[NormalizedFuzzingCrash]]:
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
        merged = {**log_metrics, **metadata}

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


def _parse_metadata(path: Path) -> dict[str, Optional[float]]:
    text = read_text(path) or ""
    metrics: dict[str, Optional[float]] = {}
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
        if RE_EXECS_TOTAL.search(line):
            metrics["execs_total"] = int(RE_EXECS_TOTAL.search(line).group(1))
        if RE_EXECS_PER_SEC.search(line):
            metrics["execs_per_sec"] = float(RE_EXECS_PER_SEC.search(line).group(1))
        if RE_COVERAGE.search(line):
            metrics["coverage_units"] = int(RE_COVERAGE.search(line).group(1))
        if RE_CORPUS.search(line):
            metrics["corpus_count"] = int(RE_CORPUS.search(line).group(1))
        if RE_RSS.search(line):
            metrics["peak_rss_mb"] = int(RE_RSS.search(line).group(1))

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
