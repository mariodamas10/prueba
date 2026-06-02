from __future__ import annotations

"""Configuración de entrada para la CLI del ingestor."""

from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class IngestConfig:
    """Parámetros necesarios para parsear y persistir una ejecución.

    Notes:
        El DSN es obligatorio solo cuando `dry_run` es falso. Esta separación
        permite validar parsers en entornos sin PostgreSQL.
    """

    results_dir: Path
    source_root: Optional[Path]
    dsn: Optional[str]
    project_name: str
    repo_url: Optional[str]
    branch: Optional[str]
    commit_sha: Optional[str]
    pipeline_id: Optional[str]
    build_number: Optional[int]
    execution_type: str
    trigger_type: Optional[str]
    source_pipeline_id: Optional[str] = None
    source_build_number: Optional[int] = None
    language: str = "c_cpp"
    platform_type: str = "linux_embedded"
    dry_run: bool = False

    def validate(self) -> None:
        """Comprueba restricciones mínimas antes de iniciar la ingesta.

        Raises:
            ValueError: Si la ruta de resultados no existe o faltan metadatos
                imprescindibles para identificar el proyecto.
        """
        if not self.results_dir.exists():
            raise FileNotFoundError(f"results_dir not found: {self.results_dir}")
        if not self.results_dir.is_dir():
            raise NotADirectoryError(f"results_dir is not a directory: {self.results_dir}")
        if self.source_root is not None and not self.source_root.exists():
            raise FileNotFoundError(f"source_root not found: {self.source_root}")
        if self.source_root is not None and not self.source_root.is_dir():
            raise NotADirectoryError(f"source_root is not a directory: {self.source_root}")
        if not self.dry_run and not self.dsn:
            raise ValueError("dsn is required when dry_run is False")
        if (
            self.execution_type == "offline_reanalysis"
            and self.pipeline_id
            and self.source_pipeline_id
            and self.pipeline_id == self.source_pipeline_id
        ):
            raise ValueError(
                "offline_reanalysis source_pipeline_id must reference the original CI pipeline, "
                "not the offline reanalysis pipeline itself"
            )
