from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.config import Settings
from app.core.errors import EntityNotFoundError
from app.db.models import SastFinding, SastFindingLocation, ToolRun
from app.integrations.gitlab import GitLabClient, GitLabConfigurationError, GitLabRequestError


DEFAULT_CONTEXT_LINES = 8


@dataclass(frozen=True)
class SourceCodeEvidence:
    available: bool
    file_path: str
    start_line: int
    end_line: int | None
    content: str | None
    content_start_line: int | None
    content_end_line: int | None
    highlighted_line: int
    commit_sha: str | None
    reason: str | None = None


class SourceCodeEvidenceService:
    def __init__(
        self,
        db: Session,
        *,
        settings: Settings,
        gitlab_client: GitLabClient | None = None,
        context_lines: int = DEFAULT_CONTEXT_LINES,
    ) -> None:
        self.db = db
        self.settings = settings
        self.gitlab_client = gitlab_client
        self.context_lines = max(0, context_lines)

    def sast_location_evidence(self, *, finding_id: UUID, location_id: UUID) -> SourceCodeEvidence:
        location = self._get_sast_location(finding_id=finding_id, location_id=location_id)
        execution = location.finding.tool_run.execution
        commit_sha = execution.commit_sha
        file_path = _normalize_repo_path(location.file_path)

        if not commit_sha:
            return _unavailable(location, commit_sha, "La ejecución no tiene commit SHA asociado.")
        if file_path is None:
            return _unavailable(location, commit_sha, "La ruta del fichero no es válida para consulta en GitLab.")

        client = self.gitlab_client or self._gitlab_client()
        if client is None:
            return _unavailable(location, commit_sha, "La integración con GitLab no está configurada.")

        try:
            source = client.get_repository_file_text(file_path=file_path, ref=commit_sha)
        except GitLabRequestError as exc:
            return _unavailable(location, commit_sha, _gitlab_error_reason(exc))

        content, content_start, content_end = _slice_source(
            source,
            start_line=location.start_line,
            end_line=location.end_line,
            context_lines=self.context_lines,
        )
        if content is None:
            return _unavailable(location, commit_sha, "Las líneas del hallazgo no existen en el fichero.")

        return SourceCodeEvidence(
            available=True,
            file_path=location.file_path,
            start_line=location.start_line,
            end_line=location.end_line,
            content=content,
            content_start_line=content_start,
            content_end_line=content_end,
            highlighted_line=location.start_line,
            commit_sha=commit_sha,
        )

    def _get_sast_location(self, *, finding_id: UUID, location_id: UUID) -> SastFindingLocation:
        statement = (
            select(SastFindingLocation)
            .join(SastFinding, SastFinding.id == SastFindingLocation.finding_id)
            .options(
                joinedload(SastFindingLocation.finding)
                .joinedload(SastFinding.tool_run)
                .joinedload(ToolRun.execution)
            )
            .where(
                SastFindingLocation.id == location_id,
                SastFindingLocation.finding_id == finding_id,
            )
        )
        location = self.db.scalars(statement).unique().one_or_none()
        if location is None:
            raise EntityNotFoundError("sast_finding_location", str(location_id))
        return location

    def _gitlab_client(self) -> GitLabClient | None:
        try:
            if not (
                self.settings.gitlab_enabled
                and self.settings.gitlab_base_url
                and self.settings.gitlab_project_id
                and self.settings.gitlab_access_token_value
            ):
                return None
            return GitLabClient(
                base_url=self.settings.gitlab_base_url,
                project_id=self.settings.gitlab_project_id,
                access_token=self.settings.gitlab_access_token_value,
            )
        except GitLabConfigurationError:
            return None


def _gitlab_error_reason(exc: GitLabRequestError) -> str:
    """Traduce el fallo de GitLab a una causa accionable para la interfaz."""
    status = getattr(exc, "status_code", None)
    if status == 401:
        return (
            "GitLab rechazó el token (HTTP 401): GITLAB_ACCESS_TOKEN es inválido "
            "o ha caducado."
        )
    if status == 403:
        return (
            "GitLab denegó la lectura del repositorio (HTTP 403). El token necesita "
            "rol 'Reporter' o superior y scope 'read_repository' (o 'read_api'/'api'). "
            "Un rol 'Guest' puede crear issues pero no leer el código fuente."
        )
    if status == 404:
        return (
            "GitLab no encontró el fichero o el commit (HTTP 404). Verifica que el "
            "commit analizado existe en el proyecto GitLab configurado."
        )
    return f"No se pudo recuperar el fichero desde GitLab: {exc}"


def _slice_source(
    source: str,
    *,
    start_line: int,
    end_line: int | None,
    context_lines: int,
) -> tuple[str | None, int | None, int | None]:
    lines = source.splitlines()
    if start_line < 1 or start_line > len(lines):
        return None, None, None

    target_end = end_line if end_line and end_line >= start_line else start_line
    content_start = max(1, start_line - context_lines)
    content_end = min(len(lines), target_end + context_lines)
    return "\n".join(lines[content_start - 1 : content_end]), content_start, content_end


def _normalize_repo_path(file_path: str) -> str | None:
    normalized = file_path.strip().strip("'\"").replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if not normalized or normalized.startswith("/"):
        return None
    if any(part == ".." for part in normalized.split("/")):
        return None
    return normalized


def _unavailable(
    location: SastFindingLocation,
    commit_sha: str | None,
    reason: str,
) -> SourceCodeEvidence:
    return SourceCodeEvidence(
        available=False,
        file_path=location.file_path,
        start_line=location.start_line,
        end_line=location.end_line,
        content=None,
        content_start_line=None,
        content_end_line=None,
        highlighted_line=location.start_line,
        commit_sha=commit_sha,
        reason=reason,
    )
