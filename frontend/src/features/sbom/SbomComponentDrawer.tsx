import { Package } from "lucide-react";
import { useEffect, useState } from "react";
import { Drawer } from "../../components/drawer/Drawer";
import { SeverityPill } from "../../components/ui/SeverityPill";
import type { ComponentVulnerability } from "../../types/api";
import {
  componentPackageUrl,
  formatComponentRole,
  formatComponentVersion,
  formatReviewStatus,
  reviewStatusExplanation,
  type SbomComponentRow,
} from "./lib/sbomSelectors";
import styles from "./SbomComponentDrawer.module.css";

interface SbomComponentDrawerProps {
  component: SbomComponentRow | null;
  onClose: () => void;
}

type SbomDrawerTab = "info" | "cves";

export function SbomComponentDrawer({ component, onClose }: SbomComponentDrawerProps) {
  const [activeTab, setActiveTab] = useState<SbomDrawerTab>("info");

  useEffect(() => {
    setActiveTab("info");
  }, [component?.component.id]);

  if (!component) return null;
  const drawerVersion = formatComponentVersion(component.component.version, 80);
  const drawerTitle = drawerVersion === "-" ? component.component.name : `${component.component.name} ${drawerVersion}`;

  return (
    <Drawer
      title={drawerTitle}
      subtitle={`${formatComponentRole(component.component.component_role)} - ${componentPackageUrl(component.component)}`}
      icon={Package}
      tabs={[
        { id: "info", label: "Informacion" },
        { id: "cves", label: "CVEs", count: component.cveCount },
      ]}
      activeTab={activeTab}
      onTabChange={(tabId) => setActiveTab(tabId as SbomDrawerTab)}
      footer={<DrawerFooter recommendation={component.recommendation} />}
      onClose={onClose}
    >
      {activeTab === "info" ? <ComponentInfo row={component} /> : null}
      {activeTab === "cves" ? <ComponentCves vulnerabilities={component.vulnerabilities} /> : null}
    </Drawer>
  );
}

function ComponentInfo({ row }: { row: SbomComponentRow }) {
  const critical = row.vulnerabilities.filter((finding) => finding.reported_severity === "critical").length;
  const high = row.vulnerabilities.filter((finding) => finding.reported_severity === "high").length;

  return (
    <>
      <section className={styles.summaryGrid}>
        <article>
          <span>CVEs activos</span>
          <strong>{row.cveCount}</strong>
          <small>{critical} critico - {high} alto</small>
        </article>
        <article>
          <span>Rol</span>
          <strong>{formatComponentRole(row.component.component_role)}</strong>
          <small title={reviewStatusExplanation(row.component)}>
            {formatReviewStatus(row.component.review_status)}
          </small>
        </article>
        <article>
          <span>Presencia</span>
          <strong>{row.component.included_in_product_build ? "Build" : "No build"}</strong>
          <small>{row.component.included_in_runtime_artifact ? "runtime incluido" : "runtime no incluido"}</small>
        </article>
      </section>

      <section className={styles.section}>
        <span className={styles.eyebrow}>Identificadores</span>
        <dl className={styles.kvTable}>
          <div>
            <dt>Nombre</dt>
            <dd>{row.component.name}</dd>
          </div>
          <div>
            <dt>Version</dt>
            <dd>{formatComponentVersion(row.component.version, 80)}</dd>
          </div>
          <div>
            <dt>Rol</dt>
            <dd>{formatComponentRole(row.component.component_role)}</dd>
          </div>
          <div>
            <dt>pURL</dt>
            <dd>{row.component.purl || "-"}</dd>
          </div>
          <div>
            <dt>CPE</dt>
            <dd>{row.component.cpe || "-"}</dd>
          </div>
          <div>
            <dt>Confianza</dt>
            <dd>{row.component.confidence}</dd>
          </div>
          <div>
            <dt>Revision</dt>
            <dd title={reviewStatusExplanation(row.component)}>{formatReviewStatus(row.component.review_status)}</dd>
          </div>
          <div>
            <dt>Notas</dt>
            <dd>{row.component.notes || "-"}</dd>
          </div>
        </dl>
      </section>
    </>
  );
}

function ComponentCves({ vulnerabilities }: { vulnerabilities: ComponentVulnerability[] }) {
  if (vulnerabilities.length === 0) {
    return (
      <section className={styles.section}>
        <span className={styles.eyebrow}>CVEs activos</span>
        <p className={styles.emptyCopy}>Sin vulnerabilidades activas asociadas al componente.</p>
      </section>
    );
  }

  return (
    <section className={styles.section}>
      <span className={styles.eyebrow}>CVEs vinculados a este componente</span>
      <div className={styles.cveList}>
        {vulnerabilities.map((finding) => (
          <article key={finding.id}>
            <div>
              <strong>{finding.vulnerability_id}</strong>
              <SeverityPill severity={finding.reported_severity} />
            </div>
            <dl>
              <div>
                <dt>CVSS</dt>
                <dd>{finding.cvss_score ?? "-"}</dd>
              </div>
              <div>
                <dt>Fix</dt>
                <dd>{finding.fix_versions || "-"}</dd>
              </div>
              <div>
                <dt>Fase</dt>
                <dd>{finding.detection_phase}</dd>
              </div>
            </dl>
          </article>
        ))}
      </div>
    </section>
  );
}

function DrawerFooter({ recommendation }: { recommendation: string }) {
  return (
    <div className={styles.footer}>
      <span>Recomendación: <strong>{recommendation}</strong></span>
    </div>
  );
}
