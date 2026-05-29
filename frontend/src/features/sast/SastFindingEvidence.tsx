import type { SastFindingLocationRead, SastFindingRead } from "../../types/api";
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
  const lines = buildCodeEvidence(location);
  const highlightedLine = location?.start_line || null;

  if (!location || !lines.length || highlightedLine === null) {
    return (
      <section className={styles.evidenceSection}>
        <div className={styles.evidenceHead}>
          <span>CÓDIGO FUENTE</span>
          <small>Snippet no disponible</small>
        </div>
        <p className={styles.note}>La ingesta no recibió un source_root para capturar evidencia de código.</p>
      </section>
    );
  }

  return (
    <section className={styles.evidenceSection}>
      <div className={styles.evidenceHead}>
        <span>{location ? compactPath(location.file_path, 4).toUpperCase() : "CÓDIGO FUENTE"}</span>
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

function buildCodeEvidence(location: SastFindingLocationRead | undefined): CodeLine[] {
  if (!location?.snippet || location.snippet_start_line === null) return [];
  return location.snippet.split("\n").map((content, index) => ({
    line: location.snippet_start_line! + index,
    content,
  }));
}
