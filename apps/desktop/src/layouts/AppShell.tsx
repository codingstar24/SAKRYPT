import { useEffect, type ReactNode } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { CommandPalette, OfflineDocsModal, ToastContainer } from "@/components";
import { fetchRuntimeInfo, lockAllVaultsCommand } from "@/services/tauri";
import { useAppStore } from "@/stores/appStore";
import { useIdentityStore } from "@/stores/identityStore";
import { useThemeStore } from "@/stores/themeStore";
import { useToastStore } from "@/stores/toastStore";
import { cx } from "@/utils/cx";
import { Sidebar } from "./Sidebar";
import { Titlebar } from "./Titlebar";
import styles from "./AppShell.module.css";

export function AppShell({ children }: { children: ReactNode }) {
  const location = useLocation();
  const navigate = useNavigate();
  const setCommandPaletteOpen = useAppStore((s) => s.setCommandPaletteOpen);
  const setRuntimeInfo = useAppStore((s) => s.setRuntimeInfo);
  const markVaultsLocked = useAppStore((s) => s.markVaultsLocked);
  const refreshIdentities = useIdentityStore((s) => s.refreshAll);
  const syncFromSystem = useThemeStore((s) => s.syncFromSystem);
  const pushToast = useToastStore((s) => s.push);

  useEffect(() => {
    void fetchRuntimeInfo().then(setRuntimeInfo);
    void refreshIdentities();
  }, [refreshIdentities, setRuntimeInfo]);

  useEffect(() => {
    if (typeof window.matchMedia !== "function") return undefined;
    const media = window.matchMedia("(prefers-color-scheme: light)");
    const listener = () => syncFromSystem();
    media.addEventListener("change", listener);
    return () => media.removeEventListener("change", listener);
  }, [syncFromSystem]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.altKey) return;
      const key = e.key.toLowerCase();
      if (key === "k") {
        e.preventDefault();
        setCommandPaletteOpen(true);
      } else if (key === "e") {
        e.preventDefault();
        navigate("/encrypt");
      } else if (key === "d") {
        e.preventDefault();
        navigate("/decrypt");
      } else if (key === "l") {
        e.preventDefault();
        void lockAllVaultsCommand();
        markVaultsLocked();
        pushToast({
          tone: "info",
          title: "All vaults locked",
          description: "Vault keys cleared (Ctrl+L).",
        });
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [markVaultsLocked, navigate, pushToast, setCommandPaletteOpen]);

  return (
    <div className={styles.shell}>
      <Titlebar />
      <div className={styles.workspace}>
        <Sidebar />
        <main className={styles.main} id="main-content" tabIndex={-1}>
          <div key={location.pathname} className={cx(styles.container, "sak-route-enter")}>
            {children}
          </div>
        </main>
      </div>
      <CommandPalette />
      <OfflineDocsModal />
      <ToastContainer />
    </div>
  );
}
