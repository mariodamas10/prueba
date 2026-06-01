import styles from "./ComplianceBarList.module.css";

export type ComplianceTone = "ok" | "warn" | "bad" | "muted";

export interface ComplianceBarItem {
  key: string;
  label: string;
  value: number;
  valueLabel?: string;
  detail?: string;
  tone?: ComplianceTone;
}

interface ComplianceBarListProps {
  items: ComplianceBarItem[];
}

export function ComplianceBarList({ items }: ComplianceBarListProps) {
  return (
    <div className={styles.list}>
      {items.map((item) => (
        <div className={styles.row} key={item.key}>
          <div className={styles.meta}>
            <div>
              <span>{item.label}</span>
              {item.detail ? <small>{item.detail}</small> : null}
            </div>
            <strong>{item.valueLabel || `${item.value}%`}</strong>
          </div>
          <div className={styles.track}>
            <span className={styles[item.tone || toneFromValue(item.value)]} style={{ width: `${item.value}%` }} />
          </div>
        </div>
      ))}
    </div>
  );
}

function toneFromValue(value: number): ComplianceTone {
  if (value >= 80) return "ok";
  if (value >= 50) return "warn";
  return "bad";
}

