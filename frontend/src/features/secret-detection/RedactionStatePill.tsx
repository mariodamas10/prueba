import { formatRedactionState } from "./lib/secretDomain";
import styles from "./RedactionStatePill.module.css";

interface RedactionStatePillProps {
  state: string;
}

export function RedactionStatePill({ state }: RedactionStatePillProps) {
  const stateClass = styles[state.toLowerCase()] || "";
  return <span className={`${styles.pill} ${stateClass}`}>{formatRedactionState(state)}</span>;
}
