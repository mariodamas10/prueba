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
  const lines = buildMockCodeEvidence(location);
  const highlightedLine = location?.start_line || lines[3]?.line;

  return (
    <section className={styles.evidenceSection}>
      <div className={styles.evidenceHead}>
        <span>{location ? compactPath(location.file_path, 4).toUpperCase() : "CODIGO FUENTE"}</span>
        <small>Linea {highlightedLine} resaltada</small>
      </div>

      <pre className={styles.codeFrame} aria-label="Fragmento de codigo mock">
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

function buildMockCodeEvidence(location: SastFindingLocationRead | undefined): CodeLine[] {
  const highlightedLine = location?.start_line || 218;
  const startLine = Math.max(1, highlightedLine - 8);
  const functionName = location?.function_name || "copy_payload";

  return [
    { line: startLine, content: `// ${location?.file_path || "src/net/parser_ikev2.c"}` },
    { line: startLine + 1, content: `static int ${functionName}(uint8_t *dst, size_t dst_len,` },
    { line: startLine + 2, content: "                       const ike_msg_t *msg) {" },
    { line: startLine + 3, content: "    size_t off = 0;" },
    { line: startLine + 4, content: "    for (size_t i = 0; i < msg->n_attrs; i++) {" },
    { line: startLine + 5, content: "        uint16_t alen = ntohs(msg->attrs[i].length);" },
    { line: startLine + 6, content: "        if (alen == 0) continue;" },
    { line: startLine + 7, content: "        // falta validar (off + alen) <= dst_len" },
    { line: highlightedLine, content: "        memcpy(dst + off, msg->attrs[i].data, alen);" },
    { line: startLine + 9, content: "        off += alen;" },
    { line: startLine + 10, content: "    }" },
    { line: startLine + 11, content: "    return (int)off;" },
    { line: startLine + 12, content: "}" },
  ];
}
