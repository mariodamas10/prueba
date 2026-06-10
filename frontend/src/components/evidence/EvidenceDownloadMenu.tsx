import { ChevronDown, Download, FileJson2 } from "lucide-react";
import { useRef, useState } from "react";
import { useApiQuery } from "../../hooks/useApiQuery";
import { downloadEvidence, listDownloadableEvidence } from "../../services/devsecopsApi";
import type { EvidenceTechnique } from "../../types/execution";
import { saveDownload } from "../../utils/download";
import styles from "./EvidenceDownloadMenu.module.css";

interface EvidenceDownloadMenuProps {
  executionId?: string | null;
  technique: EvidenceTechnique;
}

export function EvidenceDownloadMenu({ executionId, technique }: EvidenceDownloadMenuProps) {
  const menuRef = useRef<HTMLDetailsElement>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const evidence = useApiQuery(
    (signal) => executionId
      ? listDownloadableEvidence(executionId, technique, { signal })
      : Promise.resolve([]),
    [executionId, technique],
    { enabled: Boolean(executionId) },
  );
  const items = evidence.data || [];

  const handleDownload = async (artifactId: string, filename: string) => {
    if (!executionId) return;
    setDownloadingId(artifactId);
    try {
      const download = await downloadEvidence(executionId, artifactId, technique);
      saveDownload(download, filename);
      if (menuRef.current) menuRef.current.open = false;
    } catch {
      window.alert("No se pudo descargar la evidencia seleccionada.");
    } finally {
      setDownloadingId(null);
    }
  };

  if (evidence.loading || !items.length) {
    return (
      <button
        className={styles.trigger}
        disabled
        title={evidence.loading ? "Consultando evidencias disponibles" : "No hay evidencias disponibles"}
        type="button"
      >
        <FileJson2 size={15} aria-hidden="true" />
        Evidencias
      </button>
    );
  }

  return (
    <details className={styles.menu} ref={menuRef}>
      <summary className={styles.trigger}>
        <FileJson2 size={15} aria-hidden="true" />
        Evidencias
        <ChevronDown size={14} aria-hidden="true" />
      </summary>
      <div className={styles.popover}>
        <span className={styles.heading}>Evidencia original</span>
        {items.map((item) => (
          <button
            className={styles.item}
            disabled={downloadingId !== null}
            key={item.id}
            onClick={() => handleDownload(item.id, item.filename)}
            type="button"
          >
            <span>
              <strong>{item.label}</strong>
              <small>{item.filename}</small>
            </span>
            <Download size={15} aria-hidden="true" />
          </button>
        ))}
      </div>
    </details>
  );
}
