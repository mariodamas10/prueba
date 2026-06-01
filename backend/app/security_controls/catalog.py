from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


ControlType = Literal["manual", "semiautomatic", "automatic"]
ControlStatus = Literal["fulfilled", "partial", "not_fulfilled", "not_evaluated", "not_applicable"]
WeightKey = Literal["critical", "high", "medium", "low"]


@dataclass(frozen=True)
class ControlCategory:
    id: str
    title: str
    capability: str
    description: str


@dataclass(frozen=True)
class SecurityControlSpec:
    id: str
    category_id: str
    title: str
    control_type: ControlType
    evidence: str
    criteria: dict[ControlStatus, str]
    frameworks: tuple[str, ...]
    weight: WeightKey


WEIGHT_VALUES: dict[WeightKey, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

WEIGHT_LABELS: dict[WeightKey, str] = {
    "critical": "Crítica",
    "high": "Alta",
    "medium": "Media",
    "low": "Baja",
}

STATUS_LABELS: dict[ControlStatus, str] = {
    "fulfilled": "Cumplido",
    "partial": "Parcial",
    "not_fulfilled": "No cumplido",
    "not_evaluated": "Sin evaluar",
    "not_applicable": "No aplicable",
}

STATUS_SCORES: dict[ControlStatus, float] = {
    "fulfilled": 1.0,
    "partial": 0.5,
    "not_fulfilled": 0.0,
    "not_evaluated": 0.0,
    "not_applicable": 0.0,
}

FRAMEWORK_LABELS: dict[str, str] = {
    "SSDF-PO": "NIST SSDF: preparación de la organización (PO)",
    "SSDF-PS": "NIST SSDF: protección del software e integridad (PS)",
    "SSDF-PW": "NIST SSDF: producción de software seguro (PW)",
    "SSDF-RV": "NIST SSDF: respuesta ante vulnerabilidades (RV)",
    "SAMM-DES": "OWASP SAMM: diseño, arquitectura y modelado de amenazas",
    "SAMM-IMP": "OWASP SAMM: implementación y construcción segura",
    "SAMM-VER": "OWASP SAMM: verificación y pruebas de seguridad",
    "SAMM-OPS": "OWASP SAMM: operación y gestión de vulnerabilidades",
    "ISO8.8": "ISO/IEC 27002:2023, control 8.8, gestión de vulnerabilidades técnicas",
    "ISO8.9": "ISO/IEC 27002:2023, control 8.9, gestión de la configuración",
    "ISO8.25": "ISO/IEC 27002:2023, control 8.25, ciclo de vida de desarrollo seguro",
    "ISO8.29": "ISO/IEC 27002:2023, control 8.29, pruebas de seguridad en desarrollo",
    "IEC-SVV": "IEC 62443-4-1, verificación y validación de seguridad (SVV)",
    "MISRA": "MISRA C/C++, reglas de codificación segura y fiable para C/C++",
    "CERT": "SEI CERT C/C++, estándares de codificación segura para C y C++",
    "SBOM": "Inventario de componentes: NTIA SBOM Minimum Elements, CycloneDX, SPDX",
    "CWE/CVSS": "MITRE CWE y FIRST CVSS: taxonomías de debilidades y métricas de severidad",
    "NVD/CPE": "Correlación de componentes y vulnerabilidades: NVD, CPE Dictionary, PURL",
    "CC-AVA": "Common Criteria / ISO/IEC 15408, familia AVA_VAN, análisis de vulnerabilidad",
    "SP800-193": "NIST SP 800-193, resiliencia e integridad de firmware de plataforma",
    "EPSS": "FIRST EPSS, probabilidad de explotación de CVEs en los próximos 30 días",
    "OSSFUZZ": "OSS-Fuzz / CIFuzz, referencia operativa de fuzzing continuo en CI",
}


def framework_display_name(framework: str) -> str:
    return FRAMEWORK_LABELS.get(framework, framework)

CATEGORIES: tuple[ControlCategory, ...] = (
    ControlCategory(
        id="governance",
        title="Gobernanza, diseño seguro y validación manual",
        capability="Gobernanza SSDLC",
        description="Controles documentales sobre diseño seguro, arquitectura y validación ofensiva.",
    ),
    ControlCategory(
        id="early-security",
        title="Seguridad temprana y detección de secretos",
        capability="Secretos y seguridad temprana",
        description="Prevención antes del commit y control de credenciales expuestas.",
    ),
    ControlCategory(
        id="sast",
        title="SAST y codificación segura",
        capability="Análisis estático",
        description="Ejecución, triaje y cumplimiento de reglas de codificación C/C++.",
    ),
    ControlCategory(
        id="sbom-sca",
        title="SBOM, SCA y dependencias",
        capability="SBOM y SCA",
        description="Inventario de componentes y riesgo de CVEs en dependencias incluidas.",
    ),
    ControlCategory(
        id="fuzzing",
        title="Fuzzing, sanitizers y análisis dinámico",
        capability="Fuzzing y sanitizers",
        description="Cobertura dinámica de superficies de entrada y tratamiento de crashes.",
    ),
    ControlCategory(
        id="hardening",
        title="Hardening e integridad del artefacto",
        capability="Hardening",
        description="Protecciones binarias e integridad del firmware o artefacto distribuido.",
    ),
    ControlCategory(
        id="monitoring",
        title="Monitorización continua de vulnerabilidades",
        capability="Monitor CVE",
        description="Reevaluación periódica de inventarios frente a inteligencia de CVEs.",
    ),
)

CATEGORY_BY_ID = {category.id: category for category in CATEGORIES}


def _criteria(
    fulfilled: str,
    partial: str,
    not_fulfilled: str,
    not_applicable: str | None = None,
) -> dict[ControlStatus, str]:
    criteria: dict[ControlStatus, str] = {
        "fulfilled": fulfilled,
        "partial": partial,
        "not_fulfilled": not_fulfilled,
    }
    if not_applicable:
        criteria["not_applicable"] = not_applicable
    return criteria


CONTROLS: tuple[SecurityControlSpec, ...] = (
    SecurityControlSpec(
        id="CTL-GOV-01",
        category_id="governance",
        title="Modelado de amenazas",
        control_type="manual",
        evidence="Documento de threat modelling o análisis equivalente.",
        criteria=_criteria(
            "Análisis con activos, amenazas, mitigaciones y responsable.",
            "Revisión informal o incompleta.",
            "No hay evidencia suficiente de modelado de amenazas.",
        ),
        frameworks=("SSDF-PW", "SAMM-DES", "IEC-SVV"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-02",
        category_id="governance",
        title="Revisión de arquitectura de seguridad",
        control_type="manual",
        evidence="Acta, documento técnico o decisión de diseño registrada.",
        criteria=_criteria(
            "Límites de confianza, interfaces expuestas y decisiones documentadas.",
            "Existen notas aisladas o revisión parcial.",
            "No hay revisión de arquitectura de seguridad.",
        ),
        frameworks=("SSDF-PW", "SAMM-DES", "IEC-SVV"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-03",
        category_id="governance",
        title="Requisitos de seguridad trazados",
        control_type="manual",
        evidence="Matriz de trazabilidad entre requisitos, controles y evidencias.",
        criteria=_criteria(
            "Requisitos trazados frente a controles y evidencias.",
            "Trazabilidad incompleta.",
            "No hay trazabilidad de requisitos de seguridad.",
        ),
        frameworks=("SSDF-PO", "ISO8.25"),
        weight="medium",
    ),
    SecurityControlSpec(
        id="CTL-GOV-04",
        category_id="governance",
        title="Pentesting o evaluación ofensiva",
        control_type="manual",
        evidence="Informe de pentesting o evaluación ofensiva equivalente.",
        criteria=_criteria(
            "Evaluación reciente con hallazgos triados y plan.",
            "Pruebas parciales o sin cierre completo.",
            "No hay evidencia de evaluación ofensiva.",
        ),
        frameworks=("SAMM-VER", "IEC-SVV", "CC-AVA"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-05",
        category_id="governance",
        title="Evaluación de canales laterales",
        control_type="manual",
        evidence="Informe de timing, consumo o revisión criptográfica.",
        criteria=_criteria(
            "Pruebas sobre módulos sensibles o exclusión formal justificada.",
            "Análisis teórico o limitado.",
            "No hay evidencia de evaluación de canales laterales.",
        ),
        frameworks=("CC-AVA", "IEC-SVV"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-06",
        category_id="governance",
        title="Evaluación frente a manipulación física",
        control_type="manual",
        evidence="Informe sobre interfaces de depuración, extracción de firmware o protección física.",
        criteria=_criteria(
            "Vectores físicos evaluados y documentados.",
            "Evaluación parcial.",
            "No hay evidencia de evaluación frente a manipulación física.",
        ),
        frameworks=("IEC-SVV", "CC-AVA", "SP800-193"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-IDE-01",
        category_id="early-security",
        title="Análisis estático en IDE",
        control_type="manual",
        evidence="Configuración de clangd/clang-tidy y evidencia de uso.",
        criteria=_criteria(
            "Configuración activa con uso sistemático verificado.",
            "Configuración sin evidencia clara de uso.",
            "No hay análisis de seguridad en IDE.",
        ),
        frameworks=("SSDF-PW", "SAMM-IMP", "CERT"),
        weight="medium",
    ),
    SecurityControlSpec(
        id="CTL-SEC-01",
        category_id="early-security",
        title="Detección de secretos en pre-commit",
        control_type="semiautomatic",
        evidence="Hook pre-commit configurado y ejecutado.",
        criteria=_criteria(
            "Hook validado en todos los entornos.",
            "Hook documentado, no validado.",
            "No hay detección local antes del commit.",
        ),
        frameworks=("SSDF-PW", "SAMM-IMP", "ISO8.25", "ISO8.29"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-SEC-02",
        category_id="early-security",
        title="Detección de secretos en pipeline",
        control_type="automatic",
        evidence="Resultado de Gitleaks o equivalente en la última ejecución.",
        criteria=_criteria(
            "Ejecución correcta en pipeline.",
            "Advertencias o cobertura parcial.",
            "No hay ejecución válida.",
        ),
        frameworks=("SSDF-PW", "ISO8.29", "SAMM-IMP"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-SEC-03",
        category_id="early-security",
        title="Secretos reales abiertos",
        control_type="semiautomatic",
        evidence="Número de secretos reales no justificados.",
        criteria=_criteria(
            "0 secretos reales abiertos.",
            "Secretos pendientes de revisión o clasificación.",
            "Al menos 1 secreto real sin justificar.",
        ),
        frameworks=("SSDF-PW", "ISO8.25", "CWE/CVSS"),
        weight="critical",
    ),
    SecurityControlSpec(
        id="CTL-SAST-01",
        category_id="sast",
        title="SAST ejecutado en el pipeline",
        control_type="automatic",
        evidence="Resultados válidos de CodeQL, Coverity o equivalente.",
        criteria=_criteria(
            "Herramientas previstas con resultados válidos.",
            "Una herramienta o advertencias no críticas.",
            "No hay resultados SAST válidos.",
        ),
        frameworks=("SSDF-PW", "ISO8.29", "SAMM-VER"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-SAST-02",
        category_id="sast",
        title="Riesgo agregado SAST",
        control_type="automatic",
        evidence="Hallazgos críticos/altos, estado de revisión y alcanzabilidad.",
        criteria=_criteria(
            "0 críticos y como máximo 3 altos revisados.",
            "Como máximo 1 crítico y 8 altos con plan.",
            "2 o más críticos, más de 8 altos o crítico en ruta expuesta.",
        ),
        frameworks=("SSDF-RV", "SAMM-OPS", "CWE/CVSS"),
        weight="critical",
    ),
    SecurityControlSpec(
        id="CTL-SAST-03",
        category_id="sast",
        title="Hallazgos SAST no revisados",
        control_type="automatic",
        evidence="Estado y antigüedad de hallazgos críticos y altos.",
        criteria=_criteria(
            "0 críticos/altos con más de 7 días sin revisar.",
            "Hallazgos nuevos con menos de 7 días.",
            "Algún crítico/alto supera 7 días sin revisión.",
        ),
        frameworks=("SSDF-RV", "SAMM-OPS"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-CERT-01",
        category_id="sast",
        title="Cumplimiento SEI CERT C/C++",
        control_type="automatic",
        evidence="Número de hallazgos CERT por nivel de impacto sin corregir.",
        criteria=_criteria(
            "0 críticos y como máximo 3 altos.",
            "Como máximo 1 crítico y 8 altos.",
            "2 o más críticos o más de 8 altos.",
        ),
        frameworks=("CERT", "SSDF-PW", "IEC-SVV"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-MISRA-01",
        category_id="sast",
        title="Cumplimiento MISRA C/C++",
        control_type="automatic",
        evidence="Incumplimientos por categoría y nivel de impacto.",
        criteria=_criteria(
            "0 críticos y como máximo 3 altos.",
            "0 críticos y como máximo 8 altos.",
            "1 o más críticos o más de 8 altos.",
        ),
        frameworks=("MISRA", "IEC-SVV", "SSDF-PW"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-SBOM-01",
        category_id="sbom-sca",
        title="SBOM generado por ejecución",
        control_type="automatic",
        evidence="SBOM CycloneDX o SPDX archivado por ejecución.",
        criteria=_criteria(
            "SBOM válido por ejecución.",
            "Errores menores o cobertura parcial.",
            "No existe SBOM.",
        ),
        frameworks=("SSDF-PS", "SSDF-PW", "SBOM"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-SBOM-02",
        category_id="sbom-sca",
        title="Formato estándar de SBOM",
        control_type="automatic",
        evidence="SBOM CycloneDX o SPDX parseable automáticamente.",
        criteria=_criteria(
            "Formato estándar sin errores de validación.",
            "Errores de validación o campos incompletos.",
            "No hay SBOM estándar procesable.",
        ),
        frameworks=("SSDF-PS", "SBOM"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-SCA-01",
        category_id="sbom-sca",
        title="SCA ejecutado sobre inventarios",
        control_type="automatic",
        evidence="Resultados de Grype, Dependency-Check o EMBA.",
        criteria=_criteria(
            "SCA cubre todos los inventarios relevantes.",
            "Una fuente o cobertura limitada.",
            "No hay análisis SCA válido.",
        ),
        frameworks=("SSDF-PW", "SSDF-RV", "ISO8.8", "IEC-SVV"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-SCA-02",
        category_id="sbom-sca",
        title="Riesgo de CVEs en dependencias",
        control_type="semiautomatic",
        evidence="CVSS, EPSS, exploit activo, exposición y estado.",
        criteria=_criteria(
            "EPSS < 0,5 %, máximo 2 críticas y 5 altas, sin exploit activo.",
            "EPSS < 5 %, máximo 3 críticas y 10 altas con plan.",
            "EPSS >= 5 %, más de 3 críticas, más de 10 altas o exploit activo.",
        ),
        frameworks=("SSDF-RV", "ISO8.8", "CWE/CVSS", "EPSS", "NVD/CPE"),
        weight="critical",
    ),
    SecurityControlSpec(
        id="CTL-SCA-03",
        category_id="sbom-sca",
        title="CVEs críticas/altas sin revisar",
        control_type="automatic",
        evidence="Estado y antigüedad de CVEs críticas y altas detectadas por SCA.",
        criteria=_criteria(
            "0 CVEs críticas/altas con más de 7 días sin revisión.",
            "CVEs nuevas con menos de 7 días.",
            "Alguna CVE crítica/alta supera 7 días sin revisión.",
        ),
        frameworks=("SSDF-RV", "ISO8.8", "CWE/CVSS"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-01",
        category_id="fuzzing",
        title="Fuzzing sobre superficies relevantes",
        control_type="automatic",
        evidence="Campañas por harness y resultados archivados.",
        criteria=_criteria(
            "Campañas sobre todas las superficies definidas.",
            "Alguna superficie excluida con justificación técnica.",
            "No hay fuzzing o evidencia suficiente.",
        ),
        frameworks=("IEC-SVV", "SAMM-VER", "SSDF-PW"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-02",
        category_id="fuzzing",
        title="Fuzzing instrumentado con ASan/UBSan",
        control_type="automatic",
        evidence="Compilación y ejecución de harnesses instrumentados.",
        criteria=_criteria(
            "ASan y UBSan activos en todos los harnesses.",
            "Un sanitizer o cobertura parcial.",
            "El fuzzing no usa sanitizers o no hay evidencia.",
        ),
        frameworks=("IEC-SVV", "CERT", "SAMM-VER"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-03",
        category_id="fuzzing",
        title="Duración mínima de campañas CI",
        control_type="automatic",
        evidence="Segundos de fuzzing por harness en CI.",
        criteria=_criteria(
            "Al menos 600 s por harness.",
            "Entre 60 s y 599 s como smoke test.",
            "Menos de 60 s o sin ejecución.",
        ),
        frameworks=("OSSFUZZ", "SAMM-VER", "IEC-SVV"),
        weight="medium",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-04",
        category_id="fuzzing",
        title="Crashes de fuzzing sin triar",
        control_type="semiautomatic",
        evidence="Número de crashes pendientes de revisión.",
        criteria=_criteria(
            "0 crashes sin triar.",
            "Crashes reproducidos, documentados y asignados.",
            "Hay crashes sin revisar o sin clasificación.",
        ),
        frameworks=("SSDF-RV", "SAMM-OPS", "OSSFUZZ"),
        weight="critical",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-05",
        category_id="fuzzing",
        title="Corpus persistente de fuzzing",
        control_type="automatic",
        evidence="Existencia y reutilización del corpus entre ejecuciones CI.",
        criteria=_criteria(
            "Corpus persistente reutilizado entre ejecuciones.",
            "Sincronización incompleta.",
            "Siempre desde corpus semilla inicial.",
        ),
        frameworks=("SAMM-VER", "OSSFUZZ"),
        weight="medium",
    ),
    SecurityControlSpec(
        id="CTL-HAR-01",
        category_id="hardening",
        title="Hardening ELF verificado",
        control_type="automatic",
        evidence="Resultado de checksec sobre binarios ELF.",
        criteria=_criteria(
            "NX, PIE, RELRO, canary y FORTIFY_SOURCE presentes.",
            "Falta una protección con justificación técnica.",
            "Falta protección sin justificar o sin verificación.",
            "Proyecto sin binario ELF aplicable.",
        ),
        frameworks=("ISO8.9", "ISO8.29", "IEC-SVV"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-HAR-02",
        category_id="hardening",
        title="Firma o integridad del firmware",
        control_type="manual",
        evidence="Firma, secure boot, hash o cadena de confianza.",
        criteria=_criteria(
            "Mecanismo de integridad implementado y documentado.",
            "Verificación parcial o manual.",
            "No hay evidencia de integridad del artefacto.",
            "Userspace sin firmware propio.",
        ),
        frameworks=("SP800-193", "IEC-SVV", "ISO8.25"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-MON-01",
        category_id="monitoring",
        title="Reevaluación continua ejecutada",
        control_type="automatic",
        evidence="Job periódico y evidencia de última ejecución correcta.",
        criteria=_criteria(
            "Job periódico con última ejecución correcta.",
            "Proceso existe con fallo o cobertura incompleta.",
            "No hay reevaluación continua.",
        ),
        frameworks=("SSDF-RV", "ISO8.8"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-MON-02",
        category_id="monitoring",
        title="Paquete de vulnerabilidades válido",
        control_type="automatic",
        evidence="Fecha, hash, firma y manifiesto del bundle.",
        criteria=_criteria(
            "Bundle firmado, verificado y dentro de vigencia.",
            "Bundle vigente sin firma o metadatos parciales.",
            "Bundle caducado, no verificable o inexistente.",
        ),
        frameworks=("SSDF-PS", "SSDF-RV", "IEC-SVV", "ISO8.8"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-MON-03",
        category_id="monitoring",
        title="Riesgo de nuevas CVEs en reevaluación",
        control_type="semiautomatic",
        evidence="CVSS, EPSS, exploit activo y estado en componentes aceptados.",
        criteria=_criteria(
            "EPSS < 0,5 %, máximo 2 críticas y 5 altas, sin exploit activo.",
            "EPSS < 5 %, máximo 3 críticas y 10 altas con plan.",
            "EPSS >= 5 %, más de 3 críticas, más de 10 altas o exploit activo.",
        ),
        frameworks=("SSDF-RV", "ISO8.8", "CWE/CVSS", "EPSS", "NVD/CPE"),
        weight="critical",
    ),
    SecurityControlSpec(
        id="CTL-MON-04",
        category_id="monitoring",
        title="Alertas críticas/altas sin revisar",
        control_type="automatic",
        evidence="Estado y antigüedad de alertas de nueva vulnerabilidad.",
        criteria=_criteria(
            "0 alertas con más de 7 días sin revisar.",
            "Alertas nuevas con menos de 7 días.",
            "Alguna alerta supera 7 días.",
        ),
        frameworks=("SSDF-RV", "SAMM-OPS"),
        weight="high",
    ),
)
