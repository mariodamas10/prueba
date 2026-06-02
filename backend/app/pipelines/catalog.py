from dataclasses import dataclass, field
from typing import Literal

from app.core.config import Settings
from app.schemas.pipeline import (
    PipelineJobRead,
    PipelineParameterOption,
    PipelineParameterRead,
)


ParameterType = Literal["boolean", "string", "choice"]
ParameterGroup = Literal["project", "tool", "compliance", "execution", "ingestion"]


@dataclass(frozen=True)
class PipelineParameterDefinition:
    name: str
    label: str
    description: str
    type: ParameterType
    group: ParameterGroup
    default: bool | str
    options: tuple[tuple[str, str], ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class PipelineJobDefinition:
    key: Literal["general", "monitoring"]
    label: str
    description: str
    settings_job_key: str
    status_poll_interval_seconds: int
    parameters: tuple[PipelineParameterDefinition, ...]


PIPELINE_JOBS: tuple[PipelineJobDefinition, ...] = (
    PipelineJobDefinition(
        key="general",
        label="Análisis DevSecOps completo",
        description="Ejecuta el pipeline principal de seguridad para Mosquitto.",
        settings_job_key="general",
        status_poll_interval_seconds=1800,
        parameters=(
            PipelineParameterDefinition(
                "PROJECT_CONFIG",
                "Configuración del proyecto",
                "Ruta del contrato DevSecOps dentro del repositorio.",
                "string",
                "project",
                ".devsecops/project.env",
            ),
            PipelineParameterDefinition(
                "AGENT_IMAGE",
                "Imagen del agente",
                "Imagen Docker que contiene las herramientas DevSecOps.",
                "string",
                "execution",
                "devsecops-agente:1.0",
            ),
            PipelineParameterDefinition(
                "DEVSECOPS_API_BASE_URL",
                "URL API DevSecOps",
                "Base URL usada por Jenkins para consultar datos auxiliares de la plataforma.",
                "string",
                "execution",
                "http://localhost:8000/api/v1",
            ),
            PipelineParameterDefinition(
                "RUN_SECRETS",
                "Secretos",
                "Ejecutar detección de secretos con Gitleaks.",
                "boolean",
                "tool",
                True,
            ),
            PipelineParameterDefinition(
                "RUN_CODEQL",
                "CodeQL",
                "Ejecutar análisis SAST con CodeQL.",
                "boolean",
                "tool",
                True,
            ),
            PipelineParameterDefinition(
                "RUN_COVERITY_STANDARD",
                "Coverity SAST",
                "Ejecutar análisis SAST estándar con Coverity.",
                "boolean",
                "tool",
                True,
            ),
            PipelineParameterDefinition(
                "RUN_COVERITY_CERT",
                "CERT",
                "Ejecutar comprobaciones CERT C con Coverity.",
                "boolean",
                "compliance",
                True,
            ),
            PipelineParameterDefinition(
                "RUN_COVERITY_MISRA",
                "MISRA",
                "Ejecutar comprobaciones MISRA C 2012 con Coverity.",
                "boolean",
                "compliance",
                False,
            ),
            PipelineParameterDefinition(
                "RUN_SCA",
                "SCA / SBOM",
                "Ejecutar generación de SBOM y análisis SCA con Syft y Grype.",
                "boolean",
                "tool",
                True,
            ),
            PipelineParameterDefinition(
                "RUN_OWASPDC",
                "OWASP Dependency-Check",
                "Ejecutar análisis SCA complementario con OWASP Dependency-Check.",
                "boolean",
                "tool",
                True,
            ),
            PipelineParameterDefinition(
                "RUN_FUZZING",
                "Fuzzing",
                "Ejecutar campañas de fuzzing del proyecto.",
                "boolean",
                "tool",
                True,
            ),
            PipelineParameterDefinition(
                "RUN_FIRMWARE",
                "Firmware / rootfs",
                "Construir o empaquetar artefactos firmware/rootfs cuando existan hooks.",
                "boolean",
                "tool",
                True,
            ),
            PipelineParameterDefinition(
                "RUN_EMBA",
                "EMBA",
                "Ejecutar análisis de firmware con EMBA.",
                "boolean",
                "tool",
                True,
            ),
            PipelineParameterDefinition(
                "RUN_HARDENING",
                "Hardening",
                "Ejecutar comprobaciones de hardening sobre el artefacto principal.",
                "boolean",
                "tool",
                True,
            ),
            PipelineParameterDefinition(
                "RUN_ETL",
                "Persistir resultados",
                "Ingerir y normalizar resultados en PostgreSQL al finalizar.",
                "boolean",
                "ingestion",
                True,
            ),
            PipelineParameterDefinition(
                "ALLOW_FUZZING_FAILURES",
                "Permitir fallos de fuzzing",
                "No marcar el pipeline como fallido solo por hallazgos de fuzzing.",
                "boolean",
                "execution",
                True,
            ),
            PipelineParameterDefinition(
                "FUZZING_CAMPAIGN_TIME",
                "Duración de fuzzing",
                "Segundos por harness de fuzzing.",
                "string",
                "execution",
                "300",
            ),
        ),
    ),
    PipelineJobDefinition(
        key="monitoring",
        label="Monitorización de vulnerabilidades",
        description="Reevalúa inventarios persistidos con el bundle de vulnerabilidades activo.",
        settings_job_key="monitoring",
        status_poll_interval_seconds=60,
        parameters=(
            PipelineParameterDefinition(
                "PROJECT",
                "Proyecto",
                "Namespace de artefactos que Jenkins reevalúa.",
                "string",
                "project",
                "mosquitto",
            ),
            PipelineParameterDefinition(
                "PROJECT_DB_NAME",
                "Nombre en base de datos",
                "Nombre del proyecto usado por el ETL.",
                "string",
                "project",
                "mosquitto-proyecto-base",
            ),
            PipelineParameterDefinition(
                "PROJECT_REPO_URL",
                "Repositorio",
                "Repositorio del proyecto analizado.",
                "string",
                "project",
                "https://github.com/mariodamas/mosquitto-proyecto-base",
            ),
            PipelineParameterDefinition(
                "AGENT_IMAGE",
                "Imagen del agente",
                "Imagen Docker que contiene las herramientas DevSecOps.",
                "string",
                "execution",
                "devsecops-agente:1.0",
            ),
            PipelineParameterDefinition(
                "DEVSECOPS_API_BASE_URL",
                "URL API DevSecOps",
                "Base URL usada por Jenkins para consultar datos auxiliares de la plataforma.",
                "string",
                "execution",
                "http://localhost:8000/api/v1",
            ),
            PipelineParameterDefinition(
                "REEVALUATE_SCOPE",
                "Alcance de reevaluación",
                "Reevaluar solo la última ejecución retenida o todas.",
                "choice",
                "execution",
                "latest",
                (("latest", "Última"), ("all", "Todas")),
            ),
            PipelineParameterDefinition(
                "IMPORT_LATEST_BUNDLE",
                "Importar bundle",
                "Importar el último bundle de vulnerabilidades antes del reanálisis.",
                "boolean",
                "tool",
                True,
            ),
            PipelineParameterDefinition(
                "RUN_ETL",
                "Persistir resultados",
                "Ingerir el reanálisis offline en PostgreSQL.",
                "boolean",
                "ingestion",
                True,
            ),
            PipelineParameterDefinition(
                "RUN_RETENTION",
                "Aplicar retención",
                "Aplicar política de retención de monitorización.",
                "boolean",
                "execution",
                True,
            ),
        ),
    ),
)


def list_pipeline_jobs(settings: Settings) -> list[PipelineJobRead]:
    """Devuelve el catálogo funcional enriquecido con la configuración local."""
    configured_jobs = settings.jenkins_job_map
    return [
        PipelineJobRead(
            key=job.key,
            label=job.label,
            description=job.description,
            jenkins_job_name=configured_jobs.get(job.settings_job_key),
            configured=job.settings_job_key in configured_jobs,
            status_poll_interval_seconds=job.status_poll_interval_seconds,
            parameters=[_parameter_to_schema(parameter) for parameter in job.parameters],
        )
        for job in PIPELINE_JOBS
    ]


def get_pipeline_job(key: str) -> PipelineJobDefinition | None:
    return next((job for job in PIPELINE_JOBS if job.key == key), None)


def parameter_defaults(job: PipelineJobDefinition) -> dict[str, bool | str]:
    return {parameter.name: parameter.default for parameter in job.parameters}


def normalize_parameters(
    job: PipelineJobDefinition,
    parameters: dict[str, bool | str],
) -> dict[str, bool | str]:
    """Combina defaults y overrides validando nombres, tipos y choices."""
    definitions = {parameter.name: parameter for parameter in job.parameters}
    unknown = sorted(set(parameters) - set(definitions))
    if unknown:
        raise ValueError(f"Unknown pipeline parameters: {', '.join(unknown)}")

    normalized = parameter_defaults(job)
    for name, value in parameters.items():
        definition = definitions[name]
        normalized[name] = _normalize_value(definition, value)
    return normalized


def _normalize_value(definition: PipelineParameterDefinition, value: bool | str) -> bool | str:
    if definition.type == "boolean":
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.lower() in {"true", "false"}:
            return value.lower() == "true"
        raise ValueError(f"Parameter {definition.name} must be boolean")

    if not isinstance(value, str):
        raise ValueError(f"Parameter {definition.name} must be string")

    if definition.type == "choice":
        allowed = {option[0] for option in definition.options}
        if value not in allowed:
            raise ValueError(f"Parameter {definition.name} must be one of: {', '.join(sorted(allowed))}")
    return value


def _parameter_to_schema(parameter: PipelineParameterDefinition) -> PipelineParameterRead:
    return PipelineParameterRead(
        name=parameter.name,
        label=parameter.label,
        description=parameter.description,
        type=parameter.type,
        group=parameter.group,
        default=parameter.default,
        options=[
            PipelineParameterOption(value=value, label=label)
            for value, label in parameter.options
        ],
    )
