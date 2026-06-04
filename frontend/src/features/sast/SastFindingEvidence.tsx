import { useEffect, useState } from "react";
import { getSastSourceEvidence } from "../../services/devsecopsApi";
import type { SastFindingRead, SastSourceEvidenceRead } from "../../types/api";
import { compactPath } from "../../utils/format";
import styles from "./SastFindingDrawer.module.css";

interface SastFindingEvidenceProps {
  finding: SastFindingRead;
}

interface CodeLine {
  line: number;
  content: string;
}

export function SastFindingEvidence({ finding }: SastFindingEvidenceProps) {
  const location = finding.locations[0];
  const [evidence, setEvidence] = useState<SastSourceEvidenceRead | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!location) return;

    const controller = new AbortController();
    setLoading(true);
    setError(null);
    setEvidence(null);

    getSastSourceEvidence(finding.id, location.id, { signal: controller.signal })
      .then(setEvidence)
      .catch((reason: unknown) => {
        if (controller.signal.aborted) return;
        setError(reason instanceof Error ? reason.message : "No se pudo recuperar la evidencia desde GitLab.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });

    return () => controller.abort();
  }, [finding.id, location]);

  if (loading) {
    return (
      <section className={styles.evidenceSection}>
        <div className={styles.evidenceHead}>
          <span>{location ? compactPath(location.file_path, 4).toUpperCase() : "CÓDIGO FUENTE"}</span>
          <small>Consultando GitLab</small>
        </div>
        <p className={styles.note}>Recuperando evidencia volátil del commit analizado.</p>
      </section>
    );
  }

  const lines = buildCodeEvidence(evidence);
  const highlightedLine = evidence?.highlighted_line || location?.start_line || null;

  if (!location || !evidence?.available || !lines.length || highlightedLine === null) {
    return (
      <section className={styles.evidenceSection}>
        <div className={styles.evidenceHead}>
          <span>{location ? compactPath(location.file_path, 4).toUpperCase() : "CÓDIGO FUENTE"}</span>
          <small>Snippet no disponible</small>
        </div>
        <p className={styles.note}>
          {error || evidence?.reason || "No hay ubicación de código fuente asociada a este hallazgo."}
        </p>
      </section>
    );
  }

  return (
    <section className={styles.evidenceSection}>
      <div className={styles.evidenceHead}>
        <span>{compactPath(evidence.file_path, 4).toUpperCase()}</span>
        <small>Línea {highlightedLine} resaltada</small>
      </div>

      <pre className={styles.codeFrame} aria-label="Fragmento de código">
        <code>
          {lines.map((item) => (
            <span className={item.line === highlightedLine ? styles.highlightedCodeLine : ""} key={item.line}>
              <span className={styles.lineNumber}>{item.line}</span>
              <span className={styles.codeText}>{item.content}</span>
            </span>
          ))}
        </code>
      </pre>
    </section>
  );
}

function buildCodeEvidence(evidence: SastSourceEvidenceRead | null): CodeLine[] {
  if (!evidence?.content || evidence.content_start_line === null) return [];
  return evidence.content.split("\n").map((content, index) => ({
    line: evidence.content_start_line! + index,
    content,
  }));
}
