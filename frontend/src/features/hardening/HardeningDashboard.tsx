import { Check, Shield, TriangleAlert } from "lucide-react";
import type { CSSProperties } from "react";
import { DetailHeader } from "../../components/layout/DetailHeader";
import { DetailLayout } from "../../components/layout/DetailLayout";
import type { HardeningFilters, HardeningResultRead, HardeningSummary, Page, ProjectRead } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { HardeningResultsTable } from "./HardeningResultsTable";
import {
  buildRecommendations,
  controlRatio,
  formatPlatform,
  scoreTone,
} from "./lib/hardeningSelectors";
import styles from "./HardeningPage.module.css";

interface HardeningDashboardProps {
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

export function HardeningDashboard({
  filters,
  project,
  resultsLoading,
  resultsPage,
  summary,
  onFiltersChange,
}: HardeningDashboardProps) {
  const rows = resultsPage?.items || [];
  const score = summary?.score ?? 0;
  const recommendations = buildRecommendations(rows);
  const scoreClass = scoreTone(score) === "ok" ? styles.scoreOk : styles.scoreWarn;

  return (
    <div className={styles.page}>
      <DetailHeader
        icon={Shield}
        title="Hardening - Endurecimiento de binarios"
        subtitle="checksec sobre binarios ELF del firmware y artefactos compilados."
        tools={summary?.tools?.length ? summary.tools : ["checksec"]}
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
                  <span className={styles.eyebrow}>Recomendaciones</span>
                  <h2>Acciones sugeridas</h2>
                </div>
              </div>
              <div className={styles.recommendations}>
                {recommendations.map((item) => (
                  <div
                    className={`${styles.recommendation} ${item.tone === "ok" ? styles.recommendationOk : styles.recommendationWarn}`}
                    key={item.text}
                  >
                    {item.tone === "ok" ? <Check size={14} aria-hidden="true" /> : <TriangleAlert size={14} aria-hidden="true" />}
                    <span>{item.text}</span>
                  </div>
                ))}
              </div>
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
