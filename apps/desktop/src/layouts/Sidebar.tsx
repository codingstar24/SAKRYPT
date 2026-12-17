import { useMemo, type ReactElement } from "react";
import { NavLink, useLocation } from "react-router-dom";
import {
  Atom,
  FileCheck2,
  Fingerprint,
  KeyRound,
  LayoutDashboard,
  Lock,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  ShieldCheck,
  Unlock,
  Users,
  Vault,
} from "lucide-react";
import { useAppStore } from "@/stores/appStore";
import { useIdentityStore } from "@/stores/identityStore";
import { useToastStore } from "@/stores/toastStore";
import { lockAllVaultsCommand } from "@/services/tauri";
import { cx } from "@/utils/cx";
import styles from "./Sidebar.module.css";

interface NavItem {
  to: string;
  label: string;
  icon: ReactElement;
}

export const NAV_ITEMS: NavItem[] = [
  { to: "/", label: "Overview", icon: <LayoutDashboard size={18} strokeWidth={1.6} /> },
  { to: "/sak-id", label: "SAK ID", icon: <Fingerprint size={18} strokeWidth={1.6} /> },
  { to: "/encrypt", label: "Encrypt", icon: <Lock size={18} strokeWidth={1.6} /> },
  { to: "/decrypt", label: "Decrypt", icon: <Unlock size={18} strokeWidth={1.6} /> },
  { to: "/vaults", label: "Vaults", icon: <Vault size={18} strokeWidth={1.6} /> },
  { to: "/recipients", label: "Recipients", icon: <Users size={18} strokeWidth={1.6} /> },
  { to: "/key-guardian", label: "Key Guardian", icon: <KeyRound size={18} strokeWidth={1.6} /> },
  { to: "/signatures", label: "Signatures", icon: <FileCheck2 size={18} strokeWidth={1.6} /> },
  { to: "/security-audit", label: "Security Audit", icon: <ShieldCheck size={18} strokeWidth={1.6} /> },
  { to: "/lattice-lab", label: "Lattice Lab", icon: <Atom size={18} strokeWidth={1.6} /> },
  { to: "/settings", label: "Settings", icon: <Settings size={18} strokeWidth={1.6} /> },
];

export function Sidebar() {
  const collapsed = useAppStore((s) => s.sidebarCollapsed);
  const toggleSidebar = useAppStore((s) => s.toggleSidebar);
  const markVaultsLocked = useAppStore((s) => s.markVaultsLocked);
  const identities = useIdentityStore((s) => s.identities);
  const activeIdentityId = useIdentityStore((s) => s.activeIdentityId);
  const pushToast = useToastStore((s) => s.push);
  const location = useLocation();

  const activeIdentity = useMemo(
    () =>
      identities.find((i) => i.id === activeIdentityId && !i.archived) ??
      identities.find((i) => !i.archived) ??
      null,
    [activeIdentityId, identities],
  );

  const initials = useMemo(() => {
    if (!activeIdentity) return "ID";
    return (
      activeIdentity.name
        .split(/\s+/)
        .filter(Boolean)
        .slice(0, 2)
        .map((w) => w[0]?.toUpperCase() ?? "")
        .join("") || "ID"
    );
  }, [activeIdentity]);

  const activeIndex = useMemo(() => {
    const idx = NAV_ITEMS.findIndex((item) => item.to === location.pathname);
    return idx >= 0 ? idx : 0;
  }, [location.pathname]);

  return (
    <aside
      className={cx(styles.sidebar, collapsed && styles.collapsed)}
      aria-label="Primary navigation"
    >
      <NavLink to="/sak-id" className={styles.identityCard} title="Active SAK ID">
        <span className={styles.avatar} aria-hidden="true">
          {initials}
        </span>
        <div className={styles.identityText}>
          <div className={styles.identityName}>
            {activeIdentity ? activeIdentity.name : "Create SAK ID"}
          </div>
          <div className={styles.identitySub}>
            {activeIdentity ? activeIdentity.shortFingerprint : "No active identity"}
          </div>
        </div>
      </NavLink>

      <nav className={styles.nav}>
        <div
          className={styles.activePill}
          aria-hidden="true"
          style={{
            transform: `translateY(${String(activeIndex * 38 + 8)}px)`,
          }}
        />
        {NAV_ITEMS.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.to === "/"}
            title={collapsed ? item.label : undefined}
            className={({ isActive }) =>
              cx(styles.navLink, isActive && styles.navLinkActive)
            }
          >
            <span className={styles.navIcon} aria-hidden="true">
              {item.icon}
            </span>
            <span className={styles.navLabel}>{item.label}</span>
          </NavLink>
        ))}
      </nav>

      <div className={styles.footer}>
        <button
          type="button"
          className={styles.footerBtn}
          title="Lock all vaults (Ctrl+L)"
          onClick={() => {
            void lockAllVaultsCommand();
            markVaultsLocked();
            pushToast({
              tone: "info",
              title: "All vaults locked",
              description: "Ctrl+L locks active vaults immediately.",
            });
          }}
        >
          <span className={styles.navIcon} aria-hidden="true">
            <Lock size={17} strokeWidth={1.6} />
          </span>
          <span className={styles.navLabel}>Lock all vaults</span>
        </button>

        <button
          type="button"
          className={styles.footerBtn}
          onClick={toggleSidebar}
          aria-expanded={!collapsed}
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          <span className={styles.navIcon} aria-hidden="true">
            {collapsed ? (
              <PanelLeftOpen size={17} strokeWidth={1.6} />
            ) : (
              <PanelLeftClose size={17} strokeWidth={1.6} />
            )}
          </span>
          <span className={styles.navLabel}>Collapse sidebar</span>
        </button>
      </div>
    </aside>
  );
}
