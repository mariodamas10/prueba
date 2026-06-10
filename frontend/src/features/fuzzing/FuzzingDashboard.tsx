import { Activity, DatabaseZap, Gauge, Zap } from "lucide-react";
import type { CSSProperties } from "react";
import { DetailHeader } from "../../components/layout/DetailHeader";
import { DetailLayout } from "../../components/layout/DetailLayout";
import type { FuzzingFilters, FuzzingResultRead, FuzzingSummary, Page } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { FuzzingCampaignsTable } from "./FuzzingCampaignsTable";
import { FuzzingCoverageTrendChart } from "./FuzzingCoverageTrendChart";
import {
  campaignHealth,
  campaignHealthLabel,
  completionPercent,
  formatExecRate,
  syncPercent,
} from "./lib/fuzzingSelectors";
import styles from "./FuzzingPage.module.css";

const MAX_PROGRESS_PERCENT = 100;
const MIN_PROGRESS_PERCENT = 0;
const COVERAGE_UNITS_PER_PROGRESS_POINT = 40;
const RSS_MB_PER_PROGRESS_POINT = 8;
const METRIC_ICON_SIZE = 15;

interface FuzzingDashboardProps {
  filters: FuzzingFilters;
  resultsLoading: boolean;
  resultsPage: Page<FuzzingResultRead> | null;
  summary: FuzzingSummary | null;
  onFiltersChange: (filters: FuzzingFilters) => void;
  onResultClick: (result: FuzzingResultRead) => void;
}

export function FuzzingDashboard({
  filters,
  resultsLoading,
  resultsPage,
  summary,
  onFiltersChange,
  onResultClick,
}: FuzzingDashboardProps) {
  const completion = completionPercent(summary);
  const sync = syncPercent(summary);
  const health = campaignHealth(summary);
  const healthClass =
    health === "critical" ? styles.healthCritical : health === "warn" ? styles.healthWarn : styles.healthOk;

  return (
    <div className={styles.page}>
      <DetailHeader
        icon={Zap}
        title="Fuzzing - Campañas dinámicas"
        subtitle="Ejecuciones libFuzzer sobre harnesses instrumentados, corpus persistente y cobertura generada."
        tools={summary?.tools?.length ? summary.tools : ["libFuzzer"]}
        kpis={[
          { label: "Harnesses", value: formatNumber(summary?.total_harnesses) },
          {
            label: "Crashes",
            value: formatNumber(summary?.total_crashes),
            color: (summary?.total_crashes ?? 0) > 0 ? "var(--sev-critical)" : "var(--ok)",
          },
          { label: "Ejecuciones", value: formatNumber(summary?.total_execs) },
          { label: "Exec/s medio", value: formatExecRate(summary?.average_execs_per_sec) },
          { label: "Corpus", value: formatNumber(summary?.total_corpus) },
          { label: "Cobertura", value: formatNumber(summary?.total_coverage_units) },
        ]}
      />

      <DetailLayout
        left={
          <div className={styles.left}>
            {resultsLoading || !resultsPage ? (
              <div className={styles.skeleton} />
            ) : (
              <FuzzingCampaignsTable
                page={resultsPage}
                onPageChange={(page) => onFiltersChange({ ...filters, page })}
                onResultClick={onResultClick}
              />
            )}
          </div>
        }
        right={
          <>
            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Estado dinamico</span>
                  <h2>Resultado global</h2>
                </div>
              </div>
              <div className={`${styles.healthRing} ${healthClass}`} style={{ "--score": `${completion}%` } as CSSProperties}>
                <strong>{completion}%</strong>
                <span>{campaignHealthLabel(summary)}</span>
              </div>
              <div className={styles.scoreMeta}>
                <span>{formatNumber(summary?.successful_harnesses)} ok</span>
                <span>{formatNumber(summary?.failed_harnesses)} revisar</span>
              </div>
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Cobertura operacional</span>
                  <h2>Corpus y estabilidad</h2>
                </div>
              </div>
              <div className={styles.metricList}>
                <MetricRow icon={DatabaseZap} label="Corpus sincronizado" value={`${sync}%`} percent={sync} />
                <MetricRow
                  icon={Activity}
                  label="Unidades de cobertura"
                  value={formatNumber(summary?.total_coverage_units)}
                  percent={Math.min(
                    MAX_PROGRESS_PERCENT,
                    (summary?.total_coverage_units ?? 0) / COVERAGE_UNITS_PER_PROGRESS_POINT,
                  )}
                />
                <MetricRow
                  icon={Gauge}
                  label="Pico RSS"
                  value={`${formatNumber(summary?.peak_rss_mb)} MB`}
                  percent={Math.min(MAX_PROGRESS_PERCENT, (summary?.peak_rss_mb ?? 0) / RSS_MB_PER_PROGRESS_POINT)}
                />
              </div>
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Tendencia</span>
                  <h2>Cobertura, 30 días</h2>
                </div>
              </div>
              <FuzzingCoverageTrendChart points={summary?.trend || []} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Top harnesses</span>
                  <h2>Mayor volumen</h2>
                </div>
              </div>
              <div className={styles.topList}>
                {(summary?.top_harnesses || []).map((result) => (
                  <div className={styles.topItem} key={result.id}>
                    <span>{result.harness_name}</span>
                    <strong>{formatNumber(result.execs_total)}</strong>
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

function MetricRow({
  icon: Icon,
  label,
  value,
  percent,
}: {
  icon: typeof Activity;
  label: string;
  value: string;
  percent: number;
}) {
  return (
    <div className={styles.metricRow}>
      <Icon size={METRIC_ICON_SIZE} aria-hidden="true" />
      <div>
        <span>{label}</span>
        <strong>{value}</strong>
        <i>
          <b style={{ width: `${Math.max(MIN_PROGRESS_PERCENT, Math.min(MAX_PROGRESS_PERCENT, percent))}%` }} />
        </i>
      </div>
    </div>
  );
}
