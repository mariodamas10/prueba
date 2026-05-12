import type { ReactNode } from "react";
import styles from "./DetailLayout.module.css";

interface DetailLayoutProps {
  left: ReactNode;
  right: ReactNode;
}

export function DetailLayout({ left, right }: DetailLayoutProps) {
  return (
    <section className={styles.layout}>
      <div className={styles.left}>{left}</div>
      <aside className={styles.right}>{right}</aside>
    </section>
  );
}
