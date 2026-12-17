import { useEffect, useState, type ReactNode } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { Upload } from "lucide-react";
import { CommandPalette, OfflineDocsModal, OnboardingModal, ToastContainer } from "@/components";
import {
  fetchRuntimeInfo,
  importContactFromFile,
  isTauriRuntime,
  listOperations,
  loadAppSettings,
  lockAllVaultsCommand,
  subscribeDragDrop,
} from "@/services/tauri";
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
  const setSettings = useAppStore((s) => s.setSettings);
  const setRecentOperations = useAppStore((s) => s.setRecentOperations);
  const setOnboardingOpen = useAppStore((s) => s.setOnboardingOpen);
  const setPendingEncryptPaths = useAppStore((s) => s.setPendingEncryptPaths);
  const setPendingDecryptPath = useAppStore((s) => s.setPendingDecryptPath);
  const setPendingSigPath = useAppStore((s) => s.setPendingSigPath);
  const markVaultsLocked = useAppStore((s) => s.markVaultsLocked);
  const refreshIdentities = useIdentityStore((s) => s.refreshAll);
  const syncFromSystem = useThemeStore((s) => s.syncFromSystem);
  const pushToast = useToastStore((s) => s.push);

  const [dragOver, setDragOver] = useState(false);

  useEffect(() => {
    void fetchRuntimeInfo().then(setRuntimeInfo);
    void refreshIdentities();
    void listOperations(50).then(setRecentOperations);
    void loadAppSettings().then((s) => {
      setSettings(s);
      if (isTauriRuntime() && !s.onboardingCompleted) {
        setOnboardingOpen(true);
      }
    });
  }, [refreshIdentities, setOnboardingOpen, setRecentOperations, setRuntimeInfo, setSettings]);

  useEffect(() => {
    if (typeof window.matchMedia !== "function") return undefined;
    const media = window.matchMedia("(prefers-color-scheme: light)");
    const listener = () => syncFromSystem();
    media.addEventListener("change", listener);
    return () => media.removeEventListener("change", listener);
  }, [syncFromSystem]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void subscribeDragDrop((ev) => {
      if (ev.kind === "enter") {
        setDragOver(true);
      } else if (ev.kind === "leave") {
        setDragOver(false);
      } else {
        setDragOver(false);
        const paths = ev.paths;
        if (paths.length === 0) return;
        const first = paths[0] ?? "";
        const lower = first.toLowerCase();

        if (paths.length === 1 && lower.endsWith(".sak")) {
          setPendingDecryptPath(first);
          navigate("/decrypt");
        } else if (paths.length === 1 && lower.endsWith(".saksig")) {
          setPendingSigPath(first);
          navigate("/signatures");
        } else if (paths.length === 1 && lower.endsWith(".sakpub")) {
          void importContactFromFile(first)
            .then(async (res) => {
              await refreshIdentities();
              pushToast({
                tone: res.duplicateMatched ? "info" : "success",
                title: res.duplicateMatched ? "Contact already imported" : `Imported ${res.contact.name}`,
                description: "Starts unverified — verify fingerprint in Recipients.",
              });
              navigate("/recipients");
            })
            .catch(() => {
              pushToast({ tone: "error", title: "Could not parse dropped .sakpub file" });
            });
        } else if (paths.length === 1 && lower.endsWith(".sakvault")) {
          navigate("/vaults");
        } else {
          setPendingEncryptPaths(paths);
          navigate("/encrypt");
        }
      }
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      if (unlisten) unlisten();
    };
  }, [
    navigate,
    pushToast,
    refreshIdentities,
    setPendingDecryptPath,
    setPendingEncryptPaths,
    setPendingSigPath,
  ]);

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
      {dragOver && (
        <div className={styles.dropOverlay} aria-hidden="true">
          <Upload size={36} strokeWidth={1.6} style={{ color: "var(--accent)" }} />
          <div style={{ fontSize: "1.125rem", fontWeight: 600 }}>Drop to route in SAKRYPT</div>
          <div className="text-caption">
            .sak → Decrypt · .saksig → Verify · .sakpub → Contacts · files/folders → Encrypt
          </div>
        </div>
      )}
      <CommandPalette />
      <OfflineDocsModal />
      <OnboardingModal />
      <ToastContainer />
    </div>
  );
}
