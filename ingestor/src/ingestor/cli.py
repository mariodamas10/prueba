"""Interfaz de línea de comandos del ingestor."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
from typing import Optional
from urllib.parse import quote

from .config import IngestConfig
from .orchestrator import ingest


def build_parser() -> argparse.ArgumentParser:
    """Construye el parser de argumentos de la CLI."""
    parser = argparse.ArgumentParser(description="DevSecOps results ingestor")
    parser.add_argument("--results-dir", required=True, type=Path)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--db-host")
    parser.add_argument("--db-port", type=int, default=5432)
    parser.add_argument("--db-name")
    parser.add_argument("--db-user")
    parser.add_argument("--db-password-file", type=Path)
    parser.add_argument("--project-name", required=True)
    parser.add_argument("--repo-url")
    parser.add_argument("--branch")
    parser.add_argument("--commit-sha")
    parser.add_argument("--pipeline-id")
    parser.add_argument("--build-number", type=int)
    parser.add_argument("--source-pipeline-id")
    parser.add_argument("--source-build-number", type=int)
    parser.add_argument(
        "--execution-type",
        choices=["ci_pipeline", "offline_reanalysis", "manual_probe"],
        default="ci_pipeline",
    )
    parser.add_argument("--trigger-type", default="manual")
    parser.add_argument("--language", default="c_cpp")
    parser.add_argument("--platform-type", default="linux_embedded")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--metadata-output", type=Path)
    parser.add_argument("--log-level", default="INFO")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    """Punto de entrada ejecutable de la ingesta.

    Args:
        argv: Argumentos opcionales para pruebas; si es `None`, argparse usa
            `sys.argv`.

    Returns:
        Código de salida POSIX. `0` indica ingesta o dry-run correcto.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(level=getattr(logging, args.log_level.upper(), logging.INFO))

    source_pipeline_id = args.source_pipeline_id.strip() if args.source_pipeline_id else None

    config = IngestConfig(
        results_dir=args.results_dir,
        source_root=args.source_root,
        dsn=_resolve_dsn(args),
        project_name=args.project_name,
        repo_url=args.repo_url,
        branch=args.branch,
        commit_sha=args.commit_sha,
        pipeline_id=args.pipeline_id,
        build_number=args.build_number,
        execution_type=args.execution_type,
        trigger_type=args.trigger_type,
        source_pipeline_id=source_pipeline_id,
        source_build_number=args.source_build_number,
        language=args.language,
        platform_type=args.platform_type,
        dry_run=args.dry_run,
    )

    summary = ingest(config)
    _print_summary(summary)
    if args.metadata_output:
        _write_metadata_output(args.metadata_output, summary)
    return 0


def _resolve_dsn(args: argparse.Namespace) -> str | None:
    if args.dry_run and args.db_password_file is None:
        return None

    required = {
        "--db-host": args.db_host,
        "--db-name": args.db_name,
        "--db-user": args.db_user,
        "--db-password-file": args.db_password_file,
    }
    missing = [name for name, value in required.items() if value in (None, "")]
    if missing:
        raise ValueError(f"Missing database options: {', '.join(missing)}")

    password = args.db_password_file.read_text(encoding="utf-8").strip()
    if not password:
        raise ValueError("--db-password-file points to an empty file")

    user = quote(args.db_user, safe="")
    encoded_password = quote(password, safe="")
    database = quote(args.db_name, safe="")
    return (
        f"postgresql://{user}:{encoded_password}@"
        f"{args.db_host}:{args.db_port}/{database}"
    )


def _print_summary(summary) -> None:
    print(f"execution_id: {summary.execution_id or ''}")
    print(f"project_id: {summary.project_id or ''}")
    print(f"artifacts_detected: {summary.artifacts_detected}")
    print(f"components_detected: {summary.components_detected}")
    print(f"vulnerabilities_detected: {summary.vulnerabilities_detected}")
    print(f"sca_findings_detected: {summary.sca_findings_detected}")
    print(f"sast_findings_detected: {summary.sast_findings_detected}")
    print(f"compliance_findings_detected: {summary.compliance_findings_detected}")
    print(f"secret_findings_detected: {summary.secret_findings_detected}")
    print(f"fuzzing_results_detected: {summary.fuzzing_results_detected}")
    print(f"fuzzing_crashes_detected: {summary.fuzzing_crashes_detected}")
    print(f"hardening_results_detected: {summary.hardening_results_detected}")
    print(f"firmware_summary_detected: {summary.firmware_summary_detected}")


def _write_metadata_output(path: Path, summary) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "execution_id": summary.execution_id,
                "project_id": summary.project_id,
                "artifacts_detected": summary.artifacts_detected,
                "components_detected": summary.components_detected,
                "vulnerabilities_detected": summary.vulnerabilities_detected,
                "sca_findings_detected": summary.sca_findings_detected,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )


if __name__ == "__main__":
    raise SystemExit(main())
