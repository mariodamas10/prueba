from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class IngestConfig:
    results_dir: Path
    dsn: Optional[str]
    project_name: str
    repo_url: Optional[str]
    branch: Optional[str]
    commit_sha: Optional[str]
    pipeline_id: Optional[str]
    build_number: Optional[int]
    execution_type: str
    trigger_type: Optional[str]
    language: str = "c_cpp"
    platform_type: str = "linux_embedded"
    dry_run: bool = False

    def validate(self) -> None:
        if not self.results_dir.exists():
            raise FileNotFoundError(f"results_dir not found: {self.results_dir}")
        if not self.results_dir.is_dir():
            raise NotADirectoryError(f"results_dir is not a directory: {self.results_dir}")
        if not self.dry_run and not self.dsn:
            raise ValueError("dsn is required when dry_run is False")
