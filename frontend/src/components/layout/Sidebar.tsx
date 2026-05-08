import {
  Bug,
  Code2,
  FileWarning,
  KeyRound,
  LayoutDashboard,
  Package,
  Radar,
  ScanLine,
  Shield,
  ShieldCheck,
  Zap,
} from "lucide-react";
import type { AppRoute } from "../../routes";
import styles from "./Sidebar.module.css";

type SidebarRoute = AppRoute | "ide" | "secrets" | "sbom" | "sca" | "sanitizers" | "fuzzing" | "hardening" | "monitor" | "audit";

const navItems: Array<{
  route: SidebarRoute;
  label: string;
  icon: typeof LayoutDashboard;
  group: "Proyecto" | "Capacidades" | "Cumplimiento";
  enabled: boolean;
}> = [
  { route: "overview", label: "Overview", icon: LayoutDashboard, group: "Proyecto", enabled: true },
  { route: "ide", label: "IDE / pre-commit", icon: Code2, group: "Capacidades", enabled: false },
  { route: "secrets", label: "Secretos", icon: KeyRound, group: "Capacidades", enabled: false },
  { route: "sast", label: "SAST", icon: ScanLine, group: "Capacidades", enabled: true },
  { route: "sbom", label: "SBOM", icon: Package, group: "Capacidades", enabled: false },
  { route: "sca", label: "SCA", icon: FileWarning, group: "Capacidades", enabled: false },
  { route: "sanitizers", label: "Sanitizers", icon: Bug, group: "Capacidades", enabled: false },
  { route: "fuzzing", label: "Fuzzing", icon: Zap, group: "Capacidades", enabled: false },
  { route: "hardening", label: "Hardening", icon: Shield, group: "Capacidades", enabled: false },
  { route: "monitor", label: "Monitor CVE", icon: Radar, group: "Capacidades", enabled: false },
  { route: "audit", label: "Auditoria", icon: ShieldCheck, group: "Cumplimiento", enabled: false },
];

interface SidebarProps {
  currentRoute: AppRoute;
  onNavigate: (route: AppRoute) => void;
}

export function Sidebar({ currentRoute, onNavigate }: SidebarProps) {
  const groupedItems = navItems.reduce<Record<string, typeof navItems>>((groups, item) => {
    groups[item.group] = [...(groups[item.group] || []), item];
    return groups;
  }, {});

  return (
    <aside className={styles.sidebar}>
      <div className={styles.brand}>
        <img className={styles.logo} src="/brand/cipherbit-logo.png" alt="Cipherbit grupo Oesia" />
        <span className={styles.product}>DevSecOps Console</span>
      </div>

      <nav className={styles.sideNav} aria-label="Principal">
        {Object.entries(groupedItems).map(([group, items]) => (
          <div className={styles.navGroup} key={group}>
            <span>{group}</span>
            {items.map((item) => (
              <button
                key={item.route}
                className={currentRoute === item.route ? `${styles.navItem} ${styles.navItemActive}` : styles.navItem}
                disabled={!item.enabled}
                onClick={() => item.enabled && onNavigate(item.route as AppRoute)}
                type="button"
              >
                <item.icon size={16} aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            ))}
          </div>
        ))}
      </nav>

      <div className={styles.sideFooter}>
        <div className={styles.avatar}>MD</div>
        <div>
          <strong>Mario Damas</strong>
          <span>v0.1 skeleton</span>
        </div>
      </div>
    </aside>
  );
}
