import { Activity, DatabaseZap, Gauge, Zap } from "lucide-react";
import { useEffect, useState } from "react";
import { Drawer } from "../../components/drawer/Drawer";
import type { FuzzingCrashRead, FuzzingResultRead } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { formatExecRate, statusLabel } from "./lib/fuzzingSelectors";
import styles from "./FuzzingResultDrawer.module.css";

interface FuzzingResultDrawerProps {
  crashes: FuzzingCrashRead[];
  result: FuzzingResultRead | null;
  onClose: () => void;
}

type FuzzingDrawerTab = "detail" | "crashes";

export function FuzzingResultDrawer({ crashes, result, onClose }: FuzzingResultDrawerProps) {
  const [activeTab, setActiveTab] = useState<FuzzingDrawerTab>("detail");

  useEffect(() => {
    setActiveTab("detail");
  }, [result?.id]);

  if (!result) return null;

  return (
    <Drawer
      title={result.harness_name}
      subtitle={`${result.tool_name} - ${statusLabel(result.status)}`}
      icon={Zap}
      tabs={[
        { id: "detail", label: "Detalle" },
        { id: "crashes", label: "Crashes", count: crashes.length },
      ]}
      activeTab={activeTab}
      onTabChange={(tabId) => setActiveTab(tabId as FuzzingDrawerTab)}
      onClose={onClose}
    >
      {activeTab === "detail" ? (
        <>
          <section className={styles.summaryGrid}>
            <article>
              <Activity size={16} aria-hidden="true" />
              <span>Ejecuciones</span>
              <strong>{formatNumber(result.execs_total)}</strong>
              <small>{formatExecRate(result.execs_per_sec)}</small>
            </article>
            <article>
              <DatabaseZap size={16} aria-hidden="true" />
              <span>Corpus</span>
              <strong>{formatNumber(result.corpus_count)}</strong>
              <small>{result.persistent_synced ? "persistente sincronizado" : "sin sincronizar"}</small>
            </article>
            <article>
              <Gauge size={16} aria-hidden="true" />
              <span>Cobertura</span>
              <strong>{formatNumber(result.coverage_units)}</strong>
              <small>
                {result.peak_rss_mb === null ? "RSS no disponible" : `${formatNumber(result.peak_rss_mb)} MB RSS`}
              </small>
            </article>
          </section>

          <section className={styles.section}>
            <span className={styles.eyebrow}>Campana</span>
            <dl className={styles.kvTable}>
              <div>
                <dt>Harness</dt>
                <dd>{result.harness_name}</dd>
              </div>
              <div>
                <dt>Herramienta</dt>
                <dd>{result.tool_name}</dd>
              </div>
              <div>
                <dt>Estado</dt>
                <dd>{statusLabel(result.status)}</dd>
              </div>
              <div>
                <dt>Crashes</dt>
                <dd>{formatNumber(result.crash_count)}</dd>
              </div>
              <div>
                <dt>Corpus persistente</dt>
                <dd>{result.persistent_corpus_used ? "usado" : "no usado"}</dd>
              </div>
              <div>
                <dt>Sincronizacion</dt>
                <dd>{result.persistent_synced ? "completada" : "pendiente"}</dd>
              </div>
            </dl>
          </section>
        </>
      ) : null}

      {activeTab === "crashes" ? (
        <section className={styles.section}>
          <span className={styles.eyebrow}>Crashes almacenados</span>
          {crashes.length === 0 ? (
            <p>No hay crashes asociados a este harness.</p>
          ) : (
            <div className={styles.crashList}>
              {crashes.map((crash) => (
                <article className={styles.crashItem} key={crash.id}>
                  <strong>{crash.crash_type}</strong>
                  <span>{crash.sanitizer || crash.signal || "sin clasificador"}</span>
                  <small>{crash.stacktrace_hash || crash.status}</small>
                </article>
              ))}
            </div>
          )}
        </section>
      ) : null}
    </Drawer>
  );
}
