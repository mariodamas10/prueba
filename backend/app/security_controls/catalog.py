from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


ControlType = Literal["manual", "semiautomatic", "automatic"]
ControlStatus = Literal["fulfilled", "partial", "not_fulfilled", "not_evaluated"]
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
    criteria: dict[str, str]
    frameworks: tuple[str, ...]
    weight: WeightKey
    mock_status: ControlStatus | None = None
    mock_rationale: str | None = None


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
}

STATUS_SCORES: dict[ControlStatus, float] = {
    "fulfilled": 1.0,
    "partial": 0.5,
    "not_fulfilled": 0.0,
    "not_evaluated": 0.0,
}

CATEGORIES: tuple[ControlCategory, ...] = (
    ControlCategory(
        id="governance",
        title="Gobernanza, diseño seguro y validación manual",
        capability="Gobernanza SSDLC",
        description="Controles documentales que prueban decisiones, revisiones y excepciones.",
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


def _criteria(fulfilled: str, partial: str, not_fulfilled: str) -> dict[str, str]:
    return {
        "fulfilled": fulfilled,
        "partial": partial,
        "not_fulfilled": not_fulfilled,
    }


CONTROLS: tuple[SecurityControlSpec, ...] = (
    SecurityControlSpec(
        id="CTL-GOV-01",
        category_id="governance",
        title="Modelado de amenazas del proyecto",
        control_type="manual",
        evidence="Documento de threat modelling, STRIDE, abuso de casos de uso o análisis equivalente.",
        criteria=_criteria(
            "Existe modelado actualizado con activos, superficies de ataque, amenazas, "
            "mitigaciones y responsable.",
            "Existe una revisión informal o incompleta.",
            "No hay evidencia suficiente de modelado de amenazas.",
        ),
        frameworks=("NIST SSDF", "OWASP SAMM Threat Assessment", "IEC 62443-4-1"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-02",
        category_id="governance",
        title="Revisión de arquitectura de seguridad",
        control_type="manual",
        evidence="Acta, documento técnico o decisión registrada.",
        criteria=_criteria(
            "Se documentan limites de confianza, interfaces expuestas, flujos de datos, "
            "dependencias críticas y decisiones de seguridad.",
            "La revisión existe, pero su alcance es limitado.",
            "No hay revisión de arquitectura de seguridad.",
        ),
        frameworks=("NIST SSDF", "OWASP SAMM Architecture Assessment", "IEC 62443-4-1"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-03",
        category_id="governance",
        title="Requisitos de seguridad trazados",
        control_type="manual",
        evidence="Matriz entre requisitos, controles, historias, pruebas y evidencias.",
        criteria=_criteria(
            "Los requisitos de seguridad están trazados frente a controles y evidencias.",
            "La trazabilidad existe, pero es incompleta.",
            "No hay trazabilidad de requisitos de seguridad.",
        ),
        frameworks=("NIST SSDF", "ISO/IEC 27001", "ISO/IEC 27002 control 8.25"),
        weight="medium",
    ),
    SecurityControlSpec(
        id="CTL-GOV-04",
        category_id="governance",
        title="Gestión documentada de excepciones",
        control_type="manual",
        evidence="Registro de excepción, justificación, responsable, aceptación y revisión.",
        criteria=_criteria(
            "Toda desviación relevante tiene excepción documentada, responsable y fecha de revisión.",
            "El registro existe, pero está incompleto.",
            "La aceptación es informal o no hay registro.",
        ),
        frameworks=("NIST SSDF RV", "OWASP SAMM Defect Management", "ISO/IEC 27001"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-05",
        category_id="governance",
        title="Pruebas de pentesting o evaluación ofensiva",
        control_type="manual",
        evidence="Informe de pentesting, evaluación ofensiva interna o validación equivalente.",
        criteria=_criteria(
            "Existe evaluación reciente con hallazgos triados y plan de remediación.",
            "Las pruebas son parciales o no tienen cierre completo.",
            "No hay evidencia de evaluación ofensiva.",
        ),
        frameworks=("OWASP SAMM Security Testing", "IEC 62443-4-1", "ISO/IEC 15408"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-06",
        category_id="governance",
        title="Evaluación de ataques por canales laterales",
        control_type="manual",
        evidence="Informe de timing, consumo, emanaciones o revisión criptográfica.",
        criteria=_criteria(
            "Pruebas realizadas sobre módulos sensibles o exclusión formal justificada.",
            "Existe solo análisis teórico o limitado.",
            "No hay evidencia de evaluación de canales laterales.",
        ),
        frameworks=("Common Criteria AVA_VAN", "IEC 62443-4-1"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-07",
        category_id="governance",
        title="Evaluación frente a manipulación física",
        control_type="manual",
        evidence="Informe sobre JTAG/SWD, extracción de firmware, arranque o protección física.",
        criteria=_criteria(
            "Existe evaluación documentada de vectores de manipulación física.",
            "La revisión cubre solo algunos vectores.",
            "No hay evidencia de evaluación frente a manipulación física.",
        ),
        frameworks=("IEC 62443", "ISO/IEC 15408", "NIST SP 800-193"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-IDE-01",
        category_id="early-security",
        title="Análisis de seguridad en IDE",
        control_type="manual",
        evidence="Configuración de clangd/clang-tidy, reglas activas y evidencia de uso.",
        criteria=_criteria(
            "El análisis en IDE se usa para prevenir fallos de seguridad antes del commit.",
            "La configuración existe, pero no hay evidencia clara de uso sistemático.",
            "No hay análisis de seguridad en IDE.",
        ),
        frameworks=("NIST SSDF PW.7", "OWASP SAMM Implementation", "SEI CERT C/C++"),
        weight="medium",
    ),
    SecurityControlSpec(
        id="CTL-SEC-01",
        category_id="early-security",
        title="Detección de secretos en pre-commit",
        control_type="semiautomatic",
        evidence="Hook pre-commit configurado.",
        criteria=_criteria(
            "Existe detección local de secretos antes del commit.",
            "La configuración está documentada, pero no validada en todos los entornos.",
            "No hay detección local.",
        ),
        frameworks=("NIST SSDF", "OWASP SAMM Secure Build", "ISO/IEC 27002"),
        weight="high",
        mock_status="partial",
        mock_rationale="Mock semiautomático: requiere validación de entornos de desarrollador.",
    ),
    SecurityControlSpec(
        id="CTL-SEC-02",
        category_id="early-security",
        title="Detección de secretos en pipeline",
        control_type="automatic",
        evidence="Resultado de Gitleaks o herramienta equivalente en la última ejecución.",
        criteria=_criteria(
            "La detección de secretos se ejecutó correctamente en pipeline.",
            "La ejecución tiene advertencias, exclusiones pendientes o cobertura parcial.",
            "No hay ejecución o evidencia válida.",
        ),
        frameworks=("NIST SSDF", "OWASP SAMM Secure Build", "ISO/IEC 27002 control 8.29"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automático: se conectará a secret_finding y tool_run en la siguiente iteración.",
    ),
    SecurityControlSpec(
        id="CTL-SEC-03",
        category_id="early-security",
        title="Secretos reales abiertos",
        control_type="semiautomatic",
        evidence="Número de secretos reales no justificados.",
        criteria=_criteria(
            "Hay 0 secretos reales abiertos.",
            "No hay secretos reales confirmados, pero existen fixtures, falsos positivos o pendientes.",
            "Existe al menos 1 secreto real sin justificar.",
        ),
        frameworks=("NIST SSDF", "ISO/IEC 27002 control 8.25", "MITRE CWE-798"),
        weight="critical",
        mock_status="partial",
        mock_rationale="Mock semiautomático: pendiente distinguir secreto real, fixture y falso positivo.",
    ),
    SecurityControlSpec(
        id="CTL-SAST-01",
        category_id="sast",
        title="SAST ejecutado en pipeline",
        control_type="automatic",
        evidence="Resultados válidos de CodeQL, Coverity u otra herramienta SAST.",
        criteria=_criteria(
            "Las herramientas SAST previstas se ejecutaron con resultados válidos.",
            "Solo se ejecutó una herramienta o existen advertencias no críticas.",
            "No hay resultados SAST válidos.",
        ),
        frameworks=("NIST SSDF PW.7", "OWASP SAMM Security Testing", "ISO/IEC 27002 control 8.29"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automático: se conectará a sast_finding y tool_run.",
    ),
    SecurityControlSpec(
        id="CTL-SAST-02",
        category_id="sast",
        title="Riesgo agregado SAST por severidad",
        control_type="automatic",
        evidence="Hallazgos críticos y altos SAST abiertos, revisión y alcanzabilidad.",
        criteria=_criteria(
            "0 críticas y como máximo 3 altas; todas revisadas, mitigadas o sin impacto explotable.",
            "Como máximo 1 crítica y 8 altas, con justificación técnica y plan.",
            "2 o más críticas, más de 8 altas o crítica confirmada en ruta alcanzable.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "OWASP SAMM Defect Management", "FIRST CVSS"),
        weight="critical",
        mock_status="partial",
        mock_rationale="Mock automático: pendiente incorporar estado, antigüedad y alcanzabilidad.",
    ),
    SecurityControlSpec(
        id="CTL-SAST-03",
        category_id="sast",
        title="Hallazgos SAST nuevos o no revisados",
        control_type="automatic",
        evidence="Estado y antigüedad de hallazgos SAST.",
        criteria=_criteria(
            "Ningún crítico/alto permanece nuevo o no revisado más de 7 días.",
            "Existen críticos/altos nuevos dentro del periodo de 7 días.",
            "Cualquier crítico/alto supera 7 días sin revisión.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "OWASP SAMM Defect Management"),
        weight="high",
        mock_status="partial",
        mock_rationale="Mock automático: pendiente calcular antigüedad de triage.",
    ),
    SecurityControlSpec(
        id="CTL-CERT-01",
        category_id="sast",
        title="Cumplimiento SEI CERT C/C++",
        control_type="semiautomatic",
        evidence="Incumplimientos CERT C/C++ críticos o altos abiertos.",
        criteria=_criteria(
            "0 incumplimientos críticos/altos sin justificar.",
            "Los incumplimientos críticos/altos están revisados, justificados o planificados.",
            "Hay incumplimientos críticos/altos sin revisar o sin justificación.",
        ),
        frameworks=("SEI CERT C/C++", "NIST SSDF PW.7", "IEC 62443-4-1"),
        weight="high",
        mock_status="partial",
        mock_rationale="Mock semiautomático: pendiente consolidar compliance_finding y desviaciones.",
    ),
    SecurityControlSpec(
        id="CTL-MISRA-01",
        category_id="sast",
        title="Cumplimiento MISRA C/C++",
        control_type="semiautomatic",
        evidence="Incumplimientos MISRA por categoría y estado de desviación.",
        criteria=_criteria(
            "0 reglas obligatorias y 0 reglas requeridas sin desviación formal.",
            "0 reglas obligatorias, pero hay reglas requeridas con desviación pendiente o incompleta.",
            "Al menos 1 regla obligatoria incumplida o una regla requerida sin desviación registrada.",
        ),
        frameworks=("MISRA C/C++", "MISRA Compliance", "IEC 62443-4-1", "NIST SSDF PW.7"),
        weight="high",
        mock_status="partial",
        mock_rationale="Mock semiautomático: pendiente enlazar incumplimientos y registro de desviaciones.",
    ),
    SecurityControlSpec(
        id="CTL-SBOM-01",
        category_id="sbom-sca",
        title="SBOM generado por ejecución",
        control_type="automatic",
        evidence="SBOM CycloneDX o SPDX archivado.",
        criteria=_criteria(
            "Existe SBOM válido para la ejecución.",
            "El SBOM existe con errores menores o cobertura incompleta.",
            "No existe SBOM.",
        ),
        frameworks=("NIST SSDF PS.3", "NIST SSDF PW.4.1", "NTIA SBOM", "CycloneDX/SPDX"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automático: pendiente verificar artifact y parsing SBOM.",
    ),
    SecurityControlSpec(
        id="CTL-SBOM-02",
        category_id="sbom-sca",
        title="Formato estándar de SBOM",
        control_type="automatic",
        evidence="SBOM CycloneDX o SPDX parseable.",
        criteria=_criteria(
            "El formato es estándar y procesable automáticamente.",
            "Existe, pero presenta errores de validación o campos incompletos.",
            "No hay SBOM estándar procesable.",
        ),
        frameworks=("NIST SSDF PS.3", "NTIA SBOM", "CycloneDX/SPDX"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automático: pendiente validación formal CycloneDX/SPDX.",
    ),
    SecurityControlSpec(
        id="CTL-SCA-01",
        category_id="sbom-sca",
        title="SCA ejecutado sobre inventarios",
        control_type="automatic",
        evidence="Resultados de Grype, OWASP Dependency-Check, EMBA u otra herramienta SCA.",
        criteria=_criteria(
            "El análisis SCA cubre los inventarios relevantes.",
            "Solo cubre una fuente de inventario o la cobertura es limitada.",
            "No hay análisis SCA válido.",
        ),
        frameworks=("NIST SSDF PW.4/RV.1", "ISO/IEC 27002 control 8.8", "OWASP SAMM"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automático: pendiente calcular cobertura real de inventarios.",
    ),
    SecurityControlSpec(
        id="CTL-SCA-02",
        category_id="sbom-sca",
        title="Riesgo de CVEs críticas/altas en dependencias incluidas",
        control_type="semiautomatic",
        evidence="CVSS, EPSS, KEV, exposición, fix disponible y estado de tratamiento.",
        criteria=_criteria(
            "EPSS menor de 0.5 %, máximo 2 críticas y 5 altas, 0 KEV y con plan.",
            "EPSS entre 0.5 % y 5 %, máximo 3 críticas y 10 altas con aceptación temporal.",
            "EPSS igual o superior a 5 %, exceso de críticas/altas, KEV o crítica expuesta sin mitigar.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "ISO/IEC 27002 control 8.8", "FIRST EPSS", "CISA KEV"),
        weight="critical",
        mock_status="partial",
        mock_rationale="Mock semiautomático: pendiente incorporar EPSS, KEV y justificaciones.",
    ),
    SecurityControlSpec(
        id="CTL-SCA-03",
        category_id="sbom-sca",
        title="CVEs críticas/altas sin estado de afectación",
        control_type="semiautomatic",
        evidence="Estado affected, not affected, fixed, mitigated, false positive o accepted.",
        criteria=_criteria(
            "0 CVEs críticas/altas sin estado de afectación.",
            "Solo medias o bajas pendientes de análisis.",
            "Hay críticas o altas sin revisión de afectación.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "ISO/IEC 27002 control 8.8", "CycloneDX VEX"),
        weight="high",
        mock_status="not_fulfilled",
        mock_rationale="Mock semiautomático: se deja visible como riesgo hasta modelar VEX/afectación.",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-01",
        category_id="fuzzing",
        title="Fuzzing ejecutado sobre superficies relevantes",
        control_type="automatic",
        evidence="Campañas por harness y superficie de entrada.",
        criteria=_criteria(
            "Hay campañas sobre superficies definidas como relevantes.",
            "Alguna superficie queda fuera con justificación técnica.",
            "No hay fuzzing o evidencia suficiente.",
        ),
        frameworks=("IEC 62443-4-1", "OWASP SAMM Security Testing", "NIST SSDF"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automático: pendiente enlazar harnesses con superficies declaradas.",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-02",
        category_id="fuzzing",
        title="Fuzzing instrumentado con ASan/UBSan",
        control_type="automatic",
        evidence="Compilación y ejecución de harnesses con ASan/UBSan.",
        criteria=_criteria(
            "Los harnesses se ejecutan con ASan y UBSan activos.",
            "Solo hay un sanitizer o cobertura parcial.",
            "El fuzzing no usa sanitizers o no hay evidencia.",
        ),
        frameworks=("IEC 62443-4-1", "SEI CERT C/C++", "OWASP SAMM Security Testing"),
        weight="high",
        mock_status="partial",
        mock_rationale="Mock automático: pendiente persistir sanitizers usados por campaña.",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-03",
        category_id="fuzzing",
        title="Duración mínima de campañas CI",
        control_type="automatic",
        evidence="Segundos de fuzzing por harness.",
        criteria=_criteria(
            "Cada harness alcanza al menos 600 segundos o campaña equivalente.",
            "La ejecución dura entre 60 y 599 segundos como smoke test.",
            "Dura menos de 60 segundos o no se ejecuta.",
        ),
        frameworks=("OSS-Fuzz / CIFuzz", "OWASP SAMM Security Testing", "IEC 62443-4-1"),
        weight="medium",
        mock_status="partial",
        mock_rationale="Mock automático: pendiente persistir duración por harness.",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-04",
        category_id="fuzzing",
        title="Crashes de fuzzing sin triar",
        control_type="semiautomatic",
        evidence="Número de crashes pendientes de revisión.",
        criteria=_criteria(
            "0 crashes sin triar.",
            "Los crashes están reproducidos y documentados, pendientes de corrección.",
            "Hay crashes sin revisar o sin clasificación.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "OWASP SAMM Defect Management", "OSS-Fuzz / CIFuzz"),
        weight="critical",
        mock_status="fulfilled",
        mock_rationale="Mock semiautomático: pendiente conectar triaje específico de fuzzing_crash.",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-05",
        category_id="fuzzing",
        title="Corpus persistente de fuzzing",
        control_type="automatic",
        evidence="Existencia y reutilización del corpus entre ejecuciones.",
        criteria=_criteria(
            "Existe corpus persistente por harness y reutilización entre ejecuciones.",
            "La sincronización es incompleta.",
            "Cada ejecución parte solo del corpus semilla.",
        ),
        frameworks=("OWASP SAMM Security Testing", "OSS-Fuzz / CIFuzz"),
        weight="medium",
        mock_status="fulfilled",
        mock_rationale="Mock automático: pendiente validar persistencia por historial.",
    ),
    SecurityControlSpec(
        id="CTL-HAR-01",
        category_id="hardening",
        title="Hardening ELF verificado",
        control_type="automatic",
        evidence="Resultado de checksec o herramienta equivalente sobre binarios ELF relevantes.",
        criteria=_criteria(
            "Verificación automática y protecciones aplicables presentes: NX, PIE, RELRO, "
            "stack canary y FORTIFY_SOURCE.",
            "Falta una protección no crítica o existe justificación técnica.",
            "No hay verificación o falta protección aplicable sin justificar.",
        ),
        frameworks=("ISO/IEC 27002 controles 8.9 y 8.29", "IEC 62443-4-1"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automático: pendiente reutilizar hardening_result real.",
    ),
    SecurityControlSpec(
        id="CTL-HAR-02",
        category_id="hardening",
        title="Firma o integridad del firmware",
        control_type="manual",
        evidence="Firma, secure boot, hash, cadena de confianza o procedimiento de verificación.",
        criteria=_criteria(
            "Existe mecanismo de firma o verificación de integridad del firmware/artefacto.",
            "La verificación es parcial o manual.",
            "No hay evidencia de integridad del artefacto desplegado.",
        ),
        frameworks=("NIST SP 800-193", "IEC 62443", "ISO/IEC 27002 control 8.25"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-MON-01",
        category_id="monitoring",
        title="Reevaluación continua ejecutada",
        control_type="automatic",
        evidence="Job periódico de monitorización.",
        criteria=_criteria(
            "Existe reevaluación periódica de inventarios y última ejecución correcta.",
            "El proceso existe, pero la última ejecución falló o no cubrió todos los inventarios.",
            "No hay reevaluación continua.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "ISO/IEC 27002 control 8.8", "NIST SP 800-161r1"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automático: pendiente conectar Monitor CVE real por proyecto.",
    ),
    SecurityControlSpec(
        id="CTL-MON-02",
        category_id="monitoring",
        title="Paquete de vulnerabilidades actualizado y válido",
        control_type="automatic",
        evidence="Fecha, hash, firma y manifiesto del bundle de vulnerabilidades.",
        criteria=_criteria(
            "El paquete es válido, verificado y está dentro de vigencia.",
            "Está dentro de vigencia, pero solo hay hash o metadatos incompletos.",
            "El paquete está caducado, no es verificable o no existe.",
        ),
        frameworks=("NIST SSDF PS/RV", "ISO/IEC 27002 control 8.8", "IEC 62443-4-1"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automático: pendiente usar vulnerability_bundle vigente.",
    ),
    SecurityControlSpec(
        id="CTL-MON-03",
        category_id="monitoring",
        title="Riesgo de nuevas CVEs críticas/altas en reevaluación",
        control_type="semiautomatic",
        evidence="CVSS, EPSS, KEV, exposición, fix disponible y estado de tratamiento.",
        criteria=_criteria(
            "EPSS menor de 0.5 %, máximo 2 críticas y 5 altas, 0 KEV y con plan.",
            "EPSS entre 0.5 % y 5 %, máximo 3 críticas y 10 altas con aceptación temporal.",
            "EPSS igual o superior a 5 %, exceso de críticas/altas, KEV o crítica expuesta sin mitigar.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "ISO/IEC 27002 control 8.8", "FIRST EPSS", "CISA KEV"),
        weight="critical",
        mock_status="partial",
        mock_rationale="Mock semiautomático: pendiente integrar EPSS/KEV en monitor.",
    ),
    SecurityControlSpec(
        id="CTL-MON-04",
        category_id="monitoring",
        title="Alertas críticas/altas sin revisar",
        control_type="automatic",
        evidence="Estado y antigüedad de alertas.",
        criteria=_criteria(
            "0 alertas críticas/altas nuevas o no revisadas con más de 7 días.",
            "Existen alertas nuevas dentro del periodo de 7 días.",
            "Cualquier alerta crítica/alta supera 7 días sin revisión.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "OWASP SAMM Defect Management", "CISA KEV"),
        weight="high",
        mock_status="partial",
        mock_rationale="Mock automático: pendiente reutilizar historial de Monitor CVE.",
    ),
)
