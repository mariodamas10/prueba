import { Check, CircleSlash, ExternalLink, FileWarning, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { Drawer } from "../../components/drawer/Drawer";
import { InfoTooltip } from "../../components/ui/InfoTooltip";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { StatusPill } from "../../components/ui/StatusPill";
import { ReviewStatusIndicator } from "../sbom/ReviewStatusIndicator";
import { updateScaFindingTriage } from "../../services/devsecopsApi";
import { ApiError } from "../../services/apiClient";
import type { FindingStatus, ScaFindingRead } from "../../types/api";
import { ScaAiTriage } from "./ScaAiTriage";
import { ScaFindingHistory } from "./ScaFindingHistory";
import {
  formatComponentRole,
  formatDetectionPhase,
  formatFixVersions,
  formatFullComponentVersion,
  formatMatchType,
  formatPercent,
  formatScaStatus,
  formatSeverityLabel,
  formatScore,
} from "./lib/scaSelectors";
import styles from "./ScaFindingDrawer.module.css";

interface ScaFindingDrawerProps {
  context?: "sca" | "cve-monitor";
  finding: ScaFindingRead | null;
  onClose: () => void;
  onFindingUpdate: (finding: ScaFindingRead) => void;
}

type ScaDrawerTab = "detail" | "component" | "ai-triage" | "history" | "references";

export function ScaFindingDrawer({ context = "sca", finding, onClose, onFindingUpdate }: ScaFindingDrawerProps) {
  const [activeTab, setActiveTab] = useState<ScaDrawerTab>("detail");
  const [triageSaving, setTriageSaving] = useState(false);
  const [triageError, setTriageError] = useState<string | null>(null);

  useEffect(() => {
    setActiveTab("detail");
  }, [finding?.id]);

  if (!finding) return null;

  const applyTriage = async (status: FindingStatus) => {
    setTriageSaving(true);
    setTriageError(null);
    try {
      const updated = await updateScaFindingTriage(finding.id, { status });
      onFindingUpdate(updated);
    } catch (reason) {
      setTriageError(
        reason instanceof ApiError
          ? reason.message
          : "No se pudo actualizar el estado del hallazgo.",
      );
    } finally {
      setTriageSaving(false);
    }
  };

  return (
    <Drawer
      title={finding.vulnerability.vulnerability_id}
      subtitle={`${finding.component.name}@${formatFullComponentVersion(finding.component.version)} - ${finding.tool_name}`}
      icon={FileWarning}
      tabs={[
        { id: "detail", label: "Detalle" },
        { id: "component", label: "Componente" },
        { id: "ai-triage", label: "Triaje IA" },
        { id: "history", label: "Historial" },
        { id: "references", label: "Referencias", count: referenceCount(finding) },
      ]}
      activeTab={activeTab}
      onTabChange={(tabId) => setActiveTab(tabId as ScaDrawerTab)}
      footer={
        <DrawerFooter
          disabled={triageSaving}
          error={triageError}
          finding={finding}
          onApplyTriage={applyTriage}
        />
      }
      onClose={onClose}
    >
      {activeTab === "detail" ? <FindingDetail finding={finding} /> : null}
      {activeTab === "component" ? <ComponentDetail finding={finding} /> : null}
      {activeTab === "ai-triage" ? <ScaAiTriage finding={finding} /> : null}
      {activeTab === "history" ? <ScaFindingHistory context={context} finding={finding} /> : null}
      {activeTab === "references" ? <ReferenceList finding={finding} /> : null}
    </Drawer>
  );
}

function FindingDetail({ finding }: { finding: ScaFindingRead }) {
  return (
    <>
      <section className={styles.summaryGrid}>
        <article>
          <span>Severidad</span>
          <strong className={styles.severityValue}>{formatSeverityLabel(finding.reported_severity)}</strong>
          <small>base {formatSeverityLabel(finding.vulnerability.base_severity)}</small>
        </article>
        <article>
          <span>CVSS</span>
          <strong>{formatScore(finding.vulnerability.cvss_score)}</strong>
          <small>risk {formatScore(finding.vulnerability.risk_score)}</small>
        </article>
        <article>
          <InfoTooltip
            title="EPSS"
            highlight="EPSS Exploit Prediction Scoring System"
            body="Estima la probabilidad de explotación activa de una vulnerabilidad en los próximos días."
            meta="Se muestra como porcentaje; el percentil compara la CVE frente al resto del catálogo."
            placement="bottomStart"
            tone="warn"
          >
            <span>EPSS</span>
          </InfoTooltip>
          <strong>{formatPercent(finding.vulnerability.epss_score)}</strong>
          <small>pctl {formatPercent(finding.vulnerability.epss_percentile)}</small>
        </article>
      </section>

      <section className={styles.section}>
        <span className={styles.eyebrow}>Resumen</span>
        <div className={styles.pills}>
          <SeverityPill severity={finding.reported_severity} />
          <StatusPill status={finding.status} />
          <span className={styles.chip}>{formatDetectionPhase(finding.detection_phase)}</span>
          <span className={finding.product_impact ? styles.impact : styles.chip}>
            {finding.product_impact ? "impacto producto" : "sin impacto producto"}
          </span>
          {finding.fix_available ? <span className={styles.fixChip}>fix disponible</span> : null}
        </div>
        <p>{finding.vulnerability.description || "Sin descripción almacenada."}</p>
      </section>

      <section className={styles.section}>
        <span className={styles.eyebrow}>Datos del hallazgo</span>
        <dl className={styles.kvTable}>
          <div>
            <dt>Fuente</dt>
            <dd>{finding.vulnerability.source}</dd>
          </div>
          <div>
            <dt>Tipo de coincidencia</dt>
            <dd>{formatMatchType(finding.match_type)}</dd>
          </div>
          <div>
            <dt>Fase</dt>
            <dd>{formatDetectionPhase(finding.detection_phase)}</dd>
          </div>
          <div>
            <dt>Puntuación de riesgo</dt>
            <dd>{formatScore(finding.vulnerability.risk_score, 2)}</dd>
          </div>
          <div>
            <dt>CWE</dt>
            <dd>{finding.vulnerability.cwe_ids || "-"}</dd>
          </div>
          <div>
            <dt>CVSS vector</dt>
            <dd className={styles.monoValue}>{finding.vulnerability.cvss_vector || "-"}</dd>
          </div>
          <div>
            <dt>Fix Version</dt>
            <dd>{formatFixVersions(finding)}</dd>
          </div>
        </dl>
      </section>

      {finding.scanner_evidence?.length ? (
        <section className={styles.section}>
          <span className={styles.eyebrow}>Evidencia del escáner</span>
          <dl className={styles.kvTable}>
            {finding.scanner_evidence.map((detail, index) => (
              <div key={`${finding.id}-match-${index}`}>
                <dt>Coincidencia {index + 1}</dt>
                <dd className={styles.monoValue}>{formatScannerMatchDetail(detail)}</dd>
              </div>
            ))}
          </dl>
        </section>
      ) : null}
    </>
  );
}

function ComponentDetail({ finding }: { finding: ScaFindingRead }) {
  return (
    <section className={styles.section}>
      <span className={styles.eyebrow}>Componente afectado</span>
      <dl className={styles.kvTable}>
        <div>
          <dt>Nombre</dt>
          <dd>{finding.component.name}</dd>
        </div>
        <div>
          <dt>Version</dt>
          <dd>{formatFullComponentVersion(finding.component.version)}</dd>
        </div>
        <div>
          <dt>Rol</dt>
          <dd>{formatComponentRole(finding.component.component_role)}</dd>
        </div>
        <div>
          <dt>Build</dt>
          <dd>{finding.component.included_in_product_build ? "Incluido" : "No incluido"}</dd>
        </div>
        <div>
          <dt>Runtime</dt>
          <dd>{finding.component.included_in_runtime_artifact ? "Incluido" : "No incluido"}</dd>
        </div>
        <div>
          <dt>pURL</dt>
          <dd>{finding.component.purl || "-"}</dd>
        </div>
        <div>
          <dt>CPE</dt>
          <dd>{finding.component.cpe || "-"}</dd>
        </div>
        <div>
          <dt>Revisión</dt>
          <dd>
            <ReviewStatusIndicator component={finding.component} showConfidence={false} />
          </dd>
        </div>
      </dl>
    </section>
  );
}

function ReferenceList({ finding }: { finding: ScaFindingRead }) {
  const references = normalizedReferences(finding);

  return (
    <section className={styles.section}>
      <span className={styles.eyebrow}>Referencias</span>
      {references.length === 0 ? (
        <p>Sin referencias externas almacenadas.</p>
      ) : (
        <div className={styles.referenceList}>
          {references.map((reference) => (
            <a href={reference} key={reference} target="_blank" rel="noreferrer">
              <ExternalLink size={14} aria-hidden="true" />
              <span>{reference}</span>
            </a>
          ))}
        </div>
      )}
    </section>
  );
}

function DrawerFooter({
  disabled,
  error,
  finding,
  onApplyTriage,
}: {
  disabled: boolean;
  error: string | null;
  finding: ScaFindingRead;
  onApplyTriage: (status: FindingStatus) => void;
}) {
  return (
    <div className={styles.footer}>
      <span>Estado: <strong>{formatScaStatus(finding.status)}</strong>{error ? ` - ${error}` : ""}</span>
      <div className={styles.footerActions}>
        <button
          className={styles.buttonGhost}
          type="button"
          disabled={disabled}
          onClick={() => onApplyTriage("false_positive")}
        >
          <CircleSlash size={14} aria-hidden="true" />
          Falso positivo
        </button>
        <button
          className={styles.buttonGhost}
          type="button"
          disabled={disabled}
          onClick={() => onApplyTriage("accepted_risk")}
        >
          <ShieldCheck size={14} aria-hidden="true" />
          Aceptar riesgo
        </button>
        <button
          className={styles.button}
          type="button"
          disabled={disabled}
          onClick={() => onApplyTriage("confirmed")}
        >
          <Check size={14} aria-hidden="true" />
          Revisado
        </button>
      </div>
    </div>
  );
}

function referenceCount(finding: ScaFindingRead): number {
  return normalizedReferences(finding).length;
}

function normalizedReferences(finding: ScaFindingRead): string[] {
  const raw = finding.vulnerability.reference_urls;
  const values = Array.isArray(raw)
    ? raw
    : raw && typeof raw === "object"
      ? Object.values(raw)
      : [];
  const refs = values.filter((value): value is string => typeof value === "string" && value.length > 0);
  if (finding.vulnerability.data_source_url) refs.unshift(finding.vulnerability.data_source_url);
  return Array.from(new Set(refs));
}

function formatScannerMatchDetail(detail: Record<string, unknown>): string {
  const found = isRecord(detail.found) ? detail.found : {};
  const parts = [
    stringValue(detail.type) || stringValue(detail.matcher),
    stringValue(found.versionConstraint),
    stringList(found.cpes).join(", "),
  ].filter(Boolean);
  return parts.length ? parts.join(" | ") : JSON.stringify(detail);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringValue(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function stringList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}
