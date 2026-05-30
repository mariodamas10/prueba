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
    "critical": "Critica",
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
        title="Gobernanza, diseno seguro y validacion manual",
        capability="Gobernanza SSDLC",
        description="Controles documentales que prueban decisiones, revisiones y excepciones.",
    ),
    ControlCategory(
        id="early-security",
        title="Seguridad temprana y deteccion de secretos",
        capability="Secretos y seguridad temprana",
        description="Prevencion antes del commit y control de credenciales expuestas.",
    ),
    ControlCategory(
        id="sast",
        title="SAST y codificacion segura",
        capability="Analisis estatico",
        description="Ejecucion, triaje y cumplimiento de reglas de codificacion C/C++.",
    ),
    ControlCategory(
        id="sbom-sca",
        title="SBOM, SCA y dependencias",
        capability="SBOM y SCA",
        description="Inventario de componentes y riesgo de CVEs en dependencias incluidas.",
    ),
    ControlCategory(
        id="fuzzing",
        title="Fuzzing, sanitizers y analisis dinamico",
        capability="Fuzzing y sanitizers",
        description="Cobertura dinamica de superficies de entrada y tratamiento de crashes.",
    ),
    ControlCategory(
        id="hardening",
        title="Hardening e integridad del artefacto",
        capability="Hardening",
        description="Protecciones binarias e integridad del firmware o artefacto distribuido.",
    ),
    ControlCategory(
        id="monitoring",
        title="Monitorizacion continua de vulnerabilidades",
        capability="Monitor CVE",
        description="Reevaluacion periodica de inventarios frente a inteligencia de CVEs.",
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
        evidence="Documento de threat modelling, STRIDE, abuso de casos de uso o analisis equivalente.",
        criteria=_criteria(
            "Existe modelado actualizado con activos, superficies de ataque, amenazas, "
            "mitigaciones y responsable.",
            "Existe una revision informal o incompleta.",
            "No hay evidencia suficiente de modelado de amenazas.",
        ),
        frameworks=("NIST SSDF", "OWASP SAMM Threat Assessment", "IEC 62443-4-1"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-02",
        category_id="governance",
        title="Revision de arquitectura de seguridad",
        control_type="manual",
        evidence="Acta, documento tecnico o decision registrada.",
        criteria=_criteria(
            "Se documentan limites de confianza, interfaces expuestas, flujos de datos, "
            "dependencias criticas y decisiones de seguridad.",
            "La revision existe, pero su alcance es limitado.",
            "No hay revision de arquitectura de seguridad.",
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
            "Los requisitos de seguridad estan trazados frente a controles y evidencias.",
            "La trazabilidad existe, pero es incompleta.",
            "No hay trazabilidad de requisitos de seguridad.",
        ),
        frameworks=("NIST SSDF", "ISO/IEC 27001", "ISO/IEC 27002 control 8.25"),
        weight="medium",
    ),
    SecurityControlSpec(
        id="CTL-GOV-04",
        category_id="governance",
        title="Gestion documentada de excepciones",
        control_type="manual",
        evidence="Registro de excepcion, justificacion, responsable, aceptacion y revision.",
        criteria=_criteria(
            "Toda desviacion relevante tiene excepcion documentada, responsable y fecha de revision.",
            "El registro existe, pero esta incompleto.",
            "La aceptacion es informal o no hay registro.",
        ),
        frameworks=("NIST SSDF RV", "OWASP SAMM Defect Management", "ISO/IEC 27001"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-05",
        category_id="governance",
        title="Pruebas de pentesting o evaluacion ofensiva",
        control_type="manual",
        evidence="Informe de pentesting, evaluacion ofensiva interna o validacion equivalente.",
        criteria=_criteria(
            "Existe evaluacion reciente con hallazgos triados y plan de remediacion.",
            "Las pruebas son parciales o no tienen cierre completo.",
            "No hay evidencia de evaluacion ofensiva.",
        ),
        frameworks=("OWASP SAMM Security Testing", "IEC 62443-4-1", "ISO/IEC 15408"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-06",
        category_id="governance",
        title="Evaluacion de ataques por canales laterales",
        control_type="manual",
        evidence="Informe de timing, consumo, emanaciones o revision criptografica.",
        criteria=_criteria(
            "Pruebas realizadas sobre modulos sensibles o exclusion formal justificada.",
            "Existe solo analisis teorico o limitado.",
            "No hay evidencia de evaluacion de canales laterales.",
        ),
        frameworks=("Common Criteria AVA_VAN", "IEC 62443-4-1"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-GOV-07",
        category_id="governance",
        title="Evaluacion frente a manipulacion fisica",
        control_type="manual",
        evidence="Informe sobre JTAG/SWD, extraccion de firmware, arranque o proteccion fisica.",
        criteria=_criteria(
            "Existe evaluacion documentada de vectores de manipulacion fisica.",
            "La revision cubre solo algunos vectores.",
            "No hay evidencia de evaluacion frente a manipulacion fisica.",
        ),
        frameworks=("IEC 62443", "ISO/IEC 15408", "NIST SP 800-193"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-IDE-01",
        category_id="early-security",
        title="Analisis de seguridad en IDE",
        control_type="manual",
        evidence="Configuracion de clangd/clang-tidy, reglas activas y evidencia de uso.",
        criteria=_criteria(
            "El analisis en IDE se usa para prevenir fallos de seguridad antes del commit.",
            "La configuracion existe, pero no hay evidencia clara de uso sistematico.",
            "No hay analisis de seguridad en IDE.",
        ),
        frameworks=("NIST SSDF PW.7", "OWASP SAMM Implementation", "SEI CERT C/C++"),
        weight="medium",
    ),
    SecurityControlSpec(
        id="CTL-SEC-01",
        category_id="early-security",
        title="Deteccion de secretos en pre-commit",
        control_type="semiautomatic",
        evidence="Hook pre-commit configurado.",
        criteria=_criteria(
            "Existe deteccion local de secretos antes del commit.",
            "La configuracion esta documentada, pero no validada en todos los entornos.",
            "No hay deteccion local.",
        ),
        frameworks=("NIST SSDF", "OWASP SAMM Secure Build", "ISO/IEC 27002"),
        weight="high",
        mock_status="partial",
        mock_rationale="Mock semiautomatico: requiere validacion de entornos de desarrollador.",
    ),
    SecurityControlSpec(
        id="CTL-SEC-02",
        category_id="early-security",
        title="Deteccion de secretos en pipeline",
        control_type="automatic",
        evidence="Resultado de Gitleaks o herramienta equivalente en la ultima ejecucion.",
        criteria=_criteria(
            "La deteccion de secretos se ejecuto correctamente en pipeline.",
            "La ejecucion tiene advertencias, exclusiones pendientes o cobertura parcial.",
            "No hay ejecucion o evidencia valida.",
        ),
        frameworks=("NIST SSDF", "OWASP SAMM Secure Build", "ISO/IEC 27002 control 8.29"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automatico: se conectara a secret_finding y tool_run en la siguiente iteracion.",
    ),
    SecurityControlSpec(
        id="CTL-SEC-03",
        category_id="early-security",
        title="Secretos reales abiertos",
        control_type="semiautomatic",
        evidence="Numero de secretos reales no justificados.",
        criteria=_criteria(
            "Hay 0 secretos reales abiertos.",
            "No hay secretos reales confirmados, pero existen fixtures, falsos positivos o pendientes.",
            "Existe al menos 1 secreto real sin justificar.",
        ),
        frameworks=("NIST SSDF", "ISO/IEC 27002 control 8.25", "MITRE CWE-798"),
        weight="critical",
        mock_status="partial",
        mock_rationale="Mock semiautomatico: pendiente distinguir secreto real, fixture y falso positivo.",
    ),
    SecurityControlSpec(
        id="CTL-SAST-01",
        category_id="sast",
        title="SAST ejecutado en pipeline",
        control_type="automatic",
        evidence="Resultados validos de CodeQL, Coverity u otra herramienta SAST.",
        criteria=_criteria(
            "Las herramientas SAST previstas se ejecutaron con resultados validos.",
            "Solo se ejecuto una herramienta o existen advertencias no criticas.",
            "No hay resultados SAST validos.",
        ),
        frameworks=("NIST SSDF PW.7", "OWASP SAMM Security Testing", "ISO/IEC 27002 control 8.29"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automatico: se conectara a sast_finding y tool_run.",
    ),
    SecurityControlSpec(
        id="CTL-SAST-02",
        category_id="sast",
        title="Riesgo agregado SAST por severidad",
        control_type="automatic",
        evidence="Hallazgos criticos y altos SAST abiertos, revision y alcanzabilidad.",
        criteria=_criteria(
            "0 criticas y como maximo 3 altas; todas revisadas, mitigadas o sin impacto explotable.",
            "Como maximo 1 critica y 8 altas, con justificacion tecnica y plan.",
            "2 o mas criticas, mas de 8 altas o critica confirmada en ruta alcanzable.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "OWASP SAMM Defect Management", "FIRST CVSS"),
        weight="critical",
        mock_status="partial",
        mock_rationale="Mock automatico: pendiente incorporar estado, antiguedad y alcanzabilidad.",
    ),
    SecurityControlSpec(
        id="CTL-SAST-03",
        category_id="sast",
        title="Hallazgos SAST nuevos o no revisados",
        control_type="automatic",
        evidence="Estado y antiguedad de hallazgos SAST.",
        criteria=_criteria(
            "Ningun critico/alto permanece nuevo o no revisado mas de 7 dias.",
            "Existen criticos/altos nuevos dentro del periodo de 7 dias.",
            "Cualquier critico/alto supera 7 dias sin revision.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "OWASP SAMM Defect Management"),
        weight="high",
        mock_status="partial",
        mock_rationale="Mock automatico: pendiente calcular antiguedad de triage.",
    ),
    SecurityControlSpec(
        id="CTL-CERT-01",
        category_id="sast",
        title="Cumplimiento SEI CERT C/C++",
        control_type="semiautomatic",
        evidence="Incumplimientos CERT C/C++ criticos o altos abiertos.",
        criteria=_criteria(
            "0 incumplimientos criticos/altos sin justificar.",
            "Los incumplimientos criticos/altos estan revisados, justificados o planificados.",
            "Hay incumplimientos criticos/altos sin revisar o sin justificacion.",
        ),
        frameworks=("SEI CERT C/C++", "NIST SSDF PW.7", "IEC 62443-4-1"),
        weight="high",
        mock_status="partial",
        mock_rationale="Mock semiautomatico: pendiente consolidar compliance_finding y desviaciones.",
    ),
    SecurityControlSpec(
        id="CTL-MISRA-01",
        category_id="sast",
        title="Cumplimiento MISRA C/C++",
        control_type="semiautomatic",
        evidence="Incumplimientos MISRA por categoria y estado de desviacion.",
        criteria=_criteria(
            "0 Mandatory y 0 Required sin desviacion formal.",
            "0 Mandatory, pero hay Required con desviacion pendiente o incompleta.",
            "Al menos 1 Mandatory incumplida o Required sin desviacion registrada.",
        ),
        frameworks=("MISRA C/C++", "MISRA Compliance", "IEC 62443-4-1", "NIST SSDF PW.7"),
        weight="high",
        mock_status="partial",
        mock_rationale="Mock semiautomatico: pendiente enlazar incumplimientos y registro de desviaciones.",
    ),
    SecurityControlSpec(
        id="CTL-SBOM-01",
        category_id="sbom-sca",
        title="SBOM generado por ejecucion",
        control_type="automatic",
        evidence="SBOM CycloneDX o SPDX archivado.",
        criteria=_criteria(
            "Existe SBOM valido para la ejecucion.",
            "El SBOM existe con errores menores o cobertura incompleta.",
            "No existe SBOM.",
        ),
        frameworks=("NIST SSDF PS.3", "NIST SSDF PW.4.1", "NTIA SBOM", "CycloneDX/SPDX"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automatico: pendiente verificar artifact y parsing SBOM.",
    ),
    SecurityControlSpec(
        id="CTL-SBOM-02",
        category_id="sbom-sca",
        title="Formato estandar de SBOM",
        control_type="automatic",
        evidence="SBOM CycloneDX o SPDX parseable.",
        criteria=_criteria(
            "El formato es estandar y procesable automaticamente.",
            "Existe, pero presenta errores de validacion o campos incompletos.",
            "No hay SBOM estandar procesable.",
        ),
        frameworks=("NIST SSDF PS.3", "NTIA SBOM", "CycloneDX/SPDX"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automatico: pendiente validacion formal CycloneDX/SPDX.",
    ),
    SecurityControlSpec(
        id="CTL-SCA-01",
        category_id="sbom-sca",
        title="SCA ejecutado sobre inventarios",
        control_type="automatic",
        evidence="Resultados de Grype, OWASP Dependency-Check, EMBA u otra herramienta SCA.",
        criteria=_criteria(
            "El analisis SCA cubre los inventarios relevantes.",
            "Solo cubre una fuente de inventario o la cobertura es limitada.",
            "No hay analisis SCA valido.",
        ),
        frameworks=("NIST SSDF PW.4/RV.1", "ISO/IEC 27002 control 8.8", "OWASP SAMM"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automatico: pendiente calcular cobertura real de inventarios.",
    ),
    SecurityControlSpec(
        id="CTL-SCA-02",
        category_id="sbom-sca",
        title="Riesgo de CVEs criticas/altas en dependencias incluidas",
        control_type="semiautomatic",
        evidence="CVSS, EPSS, KEV, exposicion, fix disponible y estado de tratamiento.",
        criteria=_criteria(
            "EPSS menor de 0.5 %, maximo 2 criticas y 5 altas, 0 KEV y con plan.",
            "EPSS entre 0.5 % y 5 %, maximo 3 criticas y 10 altas con aceptacion temporal.",
            "EPSS igual o superior a 5 %, exceso de criticas/altas, KEV o critica expuesta sin mitigar.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "ISO/IEC 27002 control 8.8", "FIRST EPSS", "CISA KEV"),
        weight="critical",
        mock_status="partial",
        mock_rationale="Mock semiautomatico: pendiente incorporar EPSS, KEV y justificaciones.",
    ),
    SecurityControlSpec(
        id="CTL-SCA-03",
        category_id="sbom-sca",
        title="CVEs criticas/altas sin estado de afectacion",
        control_type="semiautomatic",
        evidence="Estado affected, not affected, fixed, mitigated, false positive o accepted.",
        criteria=_criteria(
            "0 CVEs criticas/altas sin estado de afectacion.",
            "Solo medias o bajas pendientes de analisis.",
            "Hay criticas o altas sin revision de afectacion.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "ISO/IEC 27002 control 8.8", "CycloneDX VEX"),
        weight="high",
        mock_status="not_fulfilled",
        mock_rationale="Mock semiautomatico: se deja visible como riesgo hasta modelar VEX/afectacion.",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-01",
        category_id="fuzzing",
        title="Fuzzing ejecutado sobre superficies relevantes",
        control_type="automatic",
        evidence="Campanas por harness y superficie de entrada.",
        criteria=_criteria(
            "Hay campanas sobre superficies definidas como relevantes.",
            "Alguna superficie queda fuera con justificacion tecnica.",
            "No hay fuzzing o evidencia suficiente.",
        ),
        frameworks=("IEC 62443-4-1", "OWASP SAMM Security Testing", "NIST SSDF"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automatico: pendiente enlazar harnesses con superficies declaradas.",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-02",
        category_id="fuzzing",
        title="Fuzzing instrumentado con ASan/UBSan",
        control_type="automatic",
        evidence="Compilacion y ejecucion de harnesses con ASan/UBSan.",
        criteria=_criteria(
            "Los harnesses se ejecutan con ASan y UBSan activos.",
            "Solo hay un sanitizer o cobertura parcial.",
            "El fuzzing no usa sanitizers o no hay evidencia.",
        ),
        frameworks=("IEC 62443-4-1", "SEI CERT C/C++", "OWASP SAMM Security Testing"),
        weight="high",
        mock_status="partial",
        mock_rationale="Mock automatico: pendiente persistir sanitizers usados por campana.",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-03",
        category_id="fuzzing",
        title="Duracion minima de campanas CI",
        control_type="automatic",
        evidence="Segundos de fuzzing por harness.",
        criteria=_criteria(
            "Cada harness alcanza al menos 600 segundos o campana equivalente.",
            "La ejecucion dura entre 60 y 599 segundos como smoke test.",
            "Dura menos de 60 segundos o no se ejecuta.",
        ),
        frameworks=("OSS-Fuzz / CIFuzz", "OWASP SAMM Security Testing", "IEC 62443-4-1"),
        weight="medium",
        mock_status="partial",
        mock_rationale="Mock automatico: pendiente persistir duracion por harness.",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-04",
        category_id="fuzzing",
        title="Crashes de fuzzing sin triar",
        control_type="semiautomatic",
        evidence="Numero de crashes pendientes de revision.",
        criteria=_criteria(
            "0 crashes sin triar.",
            "Los crashes estan reproducidos y documentados, pendientes de correccion.",
            "Hay crashes sin revisar o sin clasificacion.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "OWASP SAMM Defect Management", "OSS-Fuzz / CIFuzz"),
        weight="critical",
        mock_status="fulfilled",
        mock_rationale="Mock semiautomatico: pendiente conectar triaje especifico de fuzzing_crash.",
    ),
    SecurityControlSpec(
        id="CTL-FUZ-05",
        category_id="fuzzing",
        title="Corpus persistente de fuzzing",
        control_type="automatic",
        evidence="Existencia y reutilizacion del corpus entre ejecuciones.",
        criteria=_criteria(
            "Existe corpus persistente por harness y reutilizacion entre ejecuciones.",
            "La sincronizacion es incompleta.",
            "Cada ejecucion parte solo del corpus semilla.",
        ),
        frameworks=("OWASP SAMM Security Testing", "OSS-Fuzz / CIFuzz"),
        weight="medium",
        mock_status="fulfilled",
        mock_rationale="Mock automatico: pendiente validar persistencia por historial.",
    ),
    SecurityControlSpec(
        id="CTL-HAR-01",
        category_id="hardening",
        title="Hardening ELF verificado",
        control_type="automatic",
        evidence="Resultado de checksec o herramienta equivalente sobre binarios ELF relevantes.",
        criteria=_criteria(
            "Verificacion automatica y protecciones aplicables presentes: NX, PIE, RELRO, "
            "stack canary y FORTIFY_SOURCE.",
            "Falta una proteccion no critica o existe justificacion tecnica.",
            "No hay verificacion o falta proteccion aplicable sin justificar.",
        ),
        frameworks=("ISO/IEC 27002 controles 8.9 y 8.29", "IEC 62443-4-1"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automatico: pendiente reutilizar hardening_result real.",
    ),
    SecurityControlSpec(
        id="CTL-HAR-02",
        category_id="hardening",
        title="Firma o integridad del firmware",
        control_type="manual",
        evidence="Firma, secure boot, hash, cadena de confianza o procedimiento de verificacion.",
        criteria=_criteria(
            "Existe mecanismo de firma o verificacion de integridad del firmware/artefacto.",
            "La verificacion es parcial o manual.",
            "No hay evidencia de integridad del artefacto desplegado.",
        ),
        frameworks=("NIST SP 800-193", "IEC 62443", "ISO/IEC 27002 control 8.25"),
        weight="high",
    ),
    SecurityControlSpec(
        id="CTL-MON-01",
        category_id="monitoring",
        title="Reevaluacion continua ejecutada",
        control_type="automatic",
        evidence="Job periodico de monitorizacion.",
        criteria=_criteria(
            "Existe reevaluacion periodica de inventarios y ultima ejecucion correcta.",
            "El proceso existe, pero la ultima ejecucion fallo o no cubrio todos los inventarios.",
            "No hay reevaluacion continua.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "ISO/IEC 27002 control 8.8", "NIST SP 800-161r1"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automatico: pendiente conectar Monitor CVE real por proyecto.",
    ),
    SecurityControlSpec(
        id="CTL-MON-02",
        category_id="monitoring",
        title="Paquete de vulnerabilidades actualizado y valido",
        control_type="automatic",
        evidence="Fecha, hash, firma y manifiesto del bundle de vulnerabilidades.",
        criteria=_criteria(
            "El paquete es valido, verificado y esta dentro de vigencia.",
            "Esta dentro de vigencia, pero solo hay hash o metadatos incompletos.",
            "El paquete esta caducado, no es verificable o no existe.",
        ),
        frameworks=("NIST SSDF PS/RV", "ISO/IEC 27002 control 8.8", "IEC 62443-4-1"),
        weight="high",
        mock_status="fulfilled",
        mock_rationale="Mock automatico: pendiente usar vulnerability_bundle vigente.",
    ),
    SecurityControlSpec(
        id="CTL-MON-03",
        category_id="monitoring",
        title="Riesgo de nuevas CVEs criticas/altas en reevaluacion",
        control_type="semiautomatic",
        evidence="CVSS, EPSS, KEV, exposicion, fix disponible y estado de tratamiento.",
        criteria=_criteria(
            "EPSS menor de 0.5 %, maximo 2 criticas y 5 altas, 0 KEV y con plan.",
            "EPSS entre 0.5 % y 5 %, maximo 3 criticas y 10 altas con aceptacion temporal.",
            "EPSS igual o superior a 5 %, exceso de criticas/altas, KEV o critica expuesta sin mitigar.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "ISO/IEC 27002 control 8.8", "FIRST EPSS", "CISA KEV"),
        weight="critical",
        mock_status="partial",
        mock_rationale="Mock semiautomatico: pendiente integrar EPSS/KEV en monitor.",
    ),
    SecurityControlSpec(
        id="CTL-MON-04",
        category_id="monitoring",
        title="Alertas criticas/altas sin revisar",
        control_type="automatic",
        evidence="Estado y antiguedad de alertas.",
        criteria=_criteria(
            "0 alertas criticas/altas nuevas o no revisadas con mas de 7 dias.",
            "Existen alertas nuevas dentro del periodo de 7 dias.",
            "Cualquier alerta critica/alta supera 7 dias sin revision.",
        ),
        frameworks=("NIST SSDF RV.1/RV.2", "OWASP SAMM Defect Management", "CISA KEV"),
        weight="high",
        mock_status="partial",
        mock_rationale="Mock automatico: pendiente reutilizar historial de Monitor CVE.",
    ),
)

