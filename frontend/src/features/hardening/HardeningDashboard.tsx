import { Shield } from "lucide-react";
import type { CSSProperties } from "react";
import { EvidenceDownloadMenu } from "../../components/evidence/EvidenceDownloadMenu";
import { DetailHeader } from "../../components/layout/DetailHeader";
import { DetailLayout } from "../../components/layout/DetailLayout";
import type { HardeningFilters, HardeningResultRead, HardeningSummary, Page, ProjectRead } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { HardeningResultsTable } from "./HardeningResultsTable";
import {
  controlRatio,
  formatPlatform,
  scoreTone,
} from "./lib/hardeningSelectors";
import styles from "./HardeningPage.module.css";

interface HardeningDashboardProps {
  executionId?: string | null;
  filters: HardeningFilters;
  project: ProjectRead | null;
  resultsLoading: boolean;
  resultsPage: Page<HardeningResultRead> | null;
  summary: HardeningSummary | null;
  onFiltersChange: (filters: HardeningFilters) => void;
}

const controlLabels: Record<string, string> = {
  nx: "NX",
  pie: "PIE",
  relro_full: "RELRO full",
  canary: "Canary",
  fortify_source: "FORTIFY",
  stripped: "Sin símbolos",
};

const parameterHelp = [
  { label: "NX", detail: "Impide ejecutar código en zonas de memoria destinadas a datos." },
  { label: "PIE", detail: "Permite que ASLR cargue el binario en direcciones distintas en cada ejecución." },
  { label: "RELRO", detail: "Protege las tablas de reubicación; en modo full endurece la GOT frente a sobrescrituras." },
  { label: "Canary", detail: "Inserta valores centinela para detectar desbordamientos de pila." },
  { label: "FORTIFY", detail: "Añade comprobaciones de seguridad en funciones sensibles de libc." },
  { label: "Stripped", detail: "Indica que el binario no expone símbolos de depuración." },
];

export function HardeningDashboard({
  executionId,
  filters,
  project,
  resultsLoading,
  resultsPage,
  summary,
  onFiltersChange,
}: HardeningDashboardProps) {
  const score = summary?.score ?? 0;
  const scoreClass = scoreTone(score) === "ok" ? styles.scoreOk : styles.scoreWarn;

  return (
    <div className={styles.page}>
      <DetailHeader
        icon={Shield}
        title="Hardening - Endurecimiento de binarios"
        subtitle="Análisis checksec de los binarios ELF del firmware y de los artefactos compilados."
        tools={summary?.tools?.length ? summary.tools : ["checksec"]}
        actions={<EvidenceDownloadMenu executionId={executionId} technique="hardening" />}
        kpis={[
          { label: "Score", value: `${score}/100`, color: score >= 85 ? "var(--ok)" : "var(--sev-medium)" },
          { label: "Binarios", value: formatNumber(summary?.total_binaries) },
          { label: "Plataforma", value: formatPlatform(project) },
          { label: "PIE", value: controlRatio(summary, "pie") },
          { label: "RELRO full", value: controlRatio(summary, "relro_full") },
          { label: "FORTIFY", value: controlRatio(summary, "fortify_source") },
        ]}
      />

      <DetailLayout
        left={
          <div className={styles.left}>
            {resultsLoading || !resultsPage ? (
              <div className={styles.skeleton} />
            ) : (
              <HardeningResultsTable
                page={resultsPage}
                onPageChange={(page) => onFiltersChange({ ...filters, page })}
              />
            )}
          </div>
        }
        right={
          <>
            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Score de endurecimiento</span>
                  <h2>Política checksec</h2>
                </div>
              </div>
              <div className={`${styles.scoreDonut} ${scoreClass}`} style={{ "--score": `${score}%` } as CSSProperties}>
                <strong>{score}</strong>
                <span>score</span>
              </div>
              <div className={styles.scoreMeta}>
                <span>{formatNumber(summary?.passed)} conformes</span>
                <span>{formatNumber(summary?.failed)} a corregir</span>
              </div>
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Cobertura</span>
                  <h2>Controles binarios</h2>
                </div>
              </div>
              <div className={styles.controlList}>
                {Object.entries(controlLabels).map(([key, label]) => (
                  <ControlMeter
                    key={key}
                    label={label}
                    passing={summary?.controls[key]?.passing ?? 0}
                    total={summary?.controls[key]?.total ?? 0}
                    percent={summary?.controls[key]?.percent ?? 0}
                  />
                ))}
              </div>
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Parámetros</span>
                  <h2>Lectura rápida</h2>
                </div>
              </div>
              <dl className={styles.parameterList}>
                {parameterHelp.map((item) => (
                  <div key={item.label}>
                    <dt>{item.label}</dt>
                    <dd>{item.detail}</dd>
                  </div>
                ))}
              </dl>
            </article>
          </>
        }
      />
    </div>
  );
}

function ControlMeter({
  label,
  passing,
  total,
  percent,
}: {
  label: string;
  passing: number;
  total: number;
  percent: number;
}) {
  return (
    <div className={styles.controlMeter}>
      <div>
        <span>{label}</span>
        <strong>{passing}/{total}</strong>
      </div>
      <i>
        <b style={{ width: `${percent}%` }} />
      </i>
    </div>
  );
}
