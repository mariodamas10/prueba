import { normalizeSeverity, severityLabels } from "../../utils/severity";

interface SeverityPillProps {
  severity: string;
  count?: number;
}

export function SeverityPill({ severity, count }: SeverityPillProps) {
  const level = normalizeSeverity(severity);

  return (
    <span className={`severity-pill severity-pill--${level}`}>
      <span className="severity-pill__dot" />
      {severityLabels[level] || severity}
      {count !== undefined ? <b>{count}</b> : null}
    </span>
  );
}
