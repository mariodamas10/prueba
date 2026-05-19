import styles from "./BarList.module.css";

interface BarListItem {
  label: string;
  value: number;
  sub?: string | null;
}

interface BarListProps {
  items: BarListItem[];
  max?: number;
}

export function BarList({ items, max }: BarListProps) {
  const resolvedMax = Math.max(1, max || Math.max(...items.map((item) => item.value), 1));

  return (
    <div className={styles.list}>
      {items.map((item) => (
        <div className={styles.row} key={`${item.label}-${item.sub || ""}`}>
          <div className={styles.meta}>
            <span>{item.label}</span>
            <strong>{item.value}</strong>
          </div>
          <div className={styles.track}>
            <span style={{ width: `${Math.max(3, (item.value / resolvedMax) * 100)}%` }} />
          </div>
          {item.sub ? <small>{item.sub}</small> : null}
        </div>
      ))}
    </div>
  );
}
