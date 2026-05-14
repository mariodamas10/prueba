import { ExternalLink, FileWarning } from "lucide-react";
import { useEffect, useState } from "react";
import { Drawer } from "../../components/drawer/Drawer";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { StatusPill } from "../../components/ui/StatusPill";
import type { ScaFindingRead } from "../../types/api";
import {
  formatDetectionPhase,
  formatFixVersions,
  formatPercent,
  formatScore,
  formatComponentVersion,
} from "./lib/scaSelectors";
import styles from "./ScaFindingDrawer.module.css";

interface ScaFindingDrawerProps {
  finding: ScaFindingRead | null;
  onClose: () => void;
}

type ScaDrawerTab = "detail" | "component" | "references";

export function ScaFindingDrawer({ finding, onClose }: ScaFindingDrawerProps) {
  const [activeTab, setActiveTab] = useState<ScaDrawerTab>("detail");

  useEffect(() => {
    setActiveTab("detail");
  }, [finding?.id]);

  if (!finding) return null;

  return (
    <Drawer
      title={finding.vulnerability.vulnerability_id}
      subtitle={`${finding.component.name}@${formatComponentVersion(finding.component.version)} - ${finding.tool_name}`}
      icon={FileWarning}
      tabs={[
        { id: "detail", label: "Detalle" },
        { id: "component", label: "Componente" },
        { id: "references", label: "Referencias", count: referenceCount(finding) },
      ]}
      activeTab={activeTab}
      onTabChange={(tabId) => setActiveTab(tabId as ScaDrawerTab)}
      footer={<DrawerFooter finding={finding} />}
      onClose={onClose}
    >
      {activeTab === "detail" ? <FindingDetail finding={finding} /> : null}
      {activeTab === "component" ? <ComponentDetail finding={finding} /> : null}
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
          <strong>{finding.reported_severity}</strong>
          <small>base {finding.vulnerability.base_severity}</small>
        </article>
        <article>
          <span>CVSS</span>
          <strong>{formatScore(finding.vulnerability.cvss_score)}</strong>
          <small>risk {formatScore(finding.vulnerability.risk_score)}</small>
        </article>
        <article>
          <span>EPSS</span>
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
        <p>{finding.vulnerability.description || finding.evidence || "Sin descripcion almacenada."}</p>
      </section>

      <section className={styles.section}>
        <span className={styles.eyebrow}>Datos del hallazgo</span>
        <dl className={styles.kvTable}>
          <div>
            <dt>Fuente</dt>
            <dd>{finding.vulnerability.source}</dd>
          </div>
          <div>
            <dt>Match</dt>
            <dd>{finding.match_type || "-"}</dd>
          </div>
          <div>
            <dt>Fase</dt>
            <dd>{formatDetectionPhase(finding.detection_phase)}</dd>
          </div>
          <div>
            <dt>CWE</dt>
            <dd>{finding.vulnerability.cwe_ids || "-"}</dd>
          </div>
          <div>
            <dt>Fija en</dt>
            <dd>{formatFixVersions(finding)}</dd>
          </div>
          <div>
            <dt>Evidencia</dt>
            <dd>{finding.evidence || "-"}</dd>
          </div>
        </dl>
      </section>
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
          <dd>{formatComponentVersion(finding.component.version)}</dd>
        </div>
        <div>
          <dt>Rol</dt>
          <dd>{finding.component.component_role}</dd>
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
          <dt>Confianza</dt>
          <dd>{finding.component.confidence}</dd>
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

function DrawerFooter({ finding }: { finding: ScaFindingRead }) {
  return (
    <div className={styles.footer}>
      <span>
        Estado: <strong>{finding.status}</strong>
      </span>
      <span>
        Remediacion: <strong>{formatFixVersions(finding)}</strong>
      </span>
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
