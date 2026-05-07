import { severityOrder, totalSeverity } from "../../utils/severity";

interface SeverityBarProps {
  counts: Record<string, number>;
}

export function SeverityBar({ counts }: SeverityBarProps) {
  const total = totalSeverity(counts);

  return (
    <div className="severity-bar" aria-label="Distribución por severidad">
      {severityOrder.map((level) => {
        const count = counts[level] || 0;
        const width = total > 0 ? (count / total) * 100 : 0;

        return (
          <span
            key={level}
            className={`severity-bar__segment severity-bar__segment--${level}`}
            style={{ width: `${width}%` }}
            title={`${level}: ${count}`}
          />
        );
      })}
    </div>
  );
}
