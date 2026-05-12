import { ExternalLink, Package, RefreshCw } from "lucide-react";
import { useEffect, useState } from "react";
import { Drawer } from "../../components/drawer/Drawer";
import { SeverityPill } from "../../components/ui/SeverityPill";
import type { SbomComponentVulnerability } from "../../types/api";
import { formatComponentRole, type SbomComponentRow } from "./lib/sbomSelectors";
import styles from "./SbomComponentDrawer.module.css";

interface SbomComponentDrawerProps {
  component: SbomComponentRow | null;
  onClose: () => void;
}

type SbomDrawerTab = "info" | "cves" | "versions" | "dependencies" | "usage";

export function SbomComponentDrawer({ component, onClose }: SbomComponentDrawerProps) {
  const [activeTab, setActiveTab] = useState<SbomDrawerTab>("info");

  useEffect(() => {
    setActiveTab("info");
  }, [component?.component.id]);

  if (!component) return null;

  return (
    <Drawer
      title={`${component.component.name} ${component.component.version || ""}`.trim()}
      subtitle={`${component.provider} - ${component.license}`}
      icon={Package}
      tabs={[
        { id: "info", label: "Informacion" },
        { id: "cves", label: "CVEs", count: component.cveCount },
        { id: "versions", label: "Versiones", count: 4 },
        { id: "dependencies", label: "Dependencias", count: Math.max(1, component.dependencyDepth) },
        { id: "usage", label: "Uso", count: component.modules.length },
      ]}
      activeTab={activeTab}
      onTabChange={(tabId) => setActiveTab(tabId as SbomDrawerTab)}
      footer={<DrawerFooter recommendation={component.recommendation} />}
      onClose={onClose}
    >
      {activeTab === "info" ? <ComponentInfo row={component} /> : null}
      {activeTab === "cves" ? <ComponentCves vulnerabilities={component.vulnerabilities} /> : null}
      {activeTab === "versions" ? <MockSection title="Versiones detectadas" lines={["Actual en SBOM", "Version minima segura", "Version recomendada", "Version runtime"]} /> : null}
      {activeTab === "dependencies" ? <MockSection title="Dependencias" lines={["Dependencia directa del producto", `${component.dependencyDepth} niveles transitivos debajo`, "Relacion extraida del grafo CycloneDX"]} /> : null}
      {activeTab === "usage" ? <MockSection title="Modulos que lo usan" lines={component.modules} /> : null}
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
          <span>Modulos que lo usan</span>
          <strong>{row.modules.length}</strong>
          <small>{row.modules.join(", ")}</small>
        </article>
        <article>
          <span>Dependencia</span>
          <strong>{row.component.component_role === "transitive_dependency" ? "Transitiva" : "Directa"}</strong>
          <small>{row.dependencyDepth} transitivas debajo</small>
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
            <dd>{row.component.version || "-"}</dd>
          </div>
          <div>
            <dt>Licencia</dt>
            <dd>{row.license}</dd>
          </div>
          <div>
            <dt>Proveedor</dt>
            <dd>{row.provider}</dd>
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
            <dt>Introducido</dt>
            <dd>{row.introducedAt}</dd>
          </div>
          <div>
            <dt>Ultima actualizacion</dt>
            <dd>{row.updatedAt}</dd>
          </div>
        </dl>
      </section>
    </>
  );
}

function ComponentCves({ vulnerabilities }: { vulnerabilities: SbomComponentVulnerability[] }) {
  if (vulnerabilities.length === 0) {
    return <MockSection title="CVEs activos" lines={["Sin vulnerabilidades activas asociadas al componente."]} />;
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

function MockSection({ title, lines }: { title: string; lines: string[] }) {
  return (
    <section className={styles.section}>
      <span className={styles.eyebrow}>{title}</span>
      <div className={styles.mockList}>
        {lines.map((line) => (
          <span key={line}>{line}</span>
        ))}
      </div>
    </section>
  );
}

function DrawerFooter({ recommendation }: { recommendation: string }) {
  return (
    <div className={styles.footer}>
      <span>Detectado por Syft - EMBA</span>
      <div className={styles.footerActions}>
        <button className={styles.buttonGhost} type="button" disabled>
          <ExternalLink size={14} aria-hidden="true" />
          SBOM completo
        </button>
        <button className={styles.button} type="button" disabled={recommendation === "Sin accion inmediata"}>
          <RefreshCw size={14} aria-hidden="true" />
          {recommendation}
        </button>
      </div>
    </div>
  );
}
