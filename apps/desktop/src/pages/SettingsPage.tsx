import { useState } from "react";
import {
  AlertTriangle,
  Compass,
  Download,
  Monitor,
  Moon,
  PackageCheck,
  Sun,
  Trash2,
} from "lucide-react";
import {
  parseSakError,
  type AppSettings,
  type ArgonPreset,
  type ChunkSizeMiB,
  type OfflineUpdateCheckResult,
  type ThemeMode,
} from "@sakrypt/shared";
import {
  Badge,
  Banner,
  Button,
  Card,
  Input,
  Modal,
  SegmentedControl,
} from "@/components";
import { PageHeader } from "@/components/PageHeader";
import {
  clearOperations,
  DEFAULT_APP_SETTINGS,
  exportDiagnosticsFile,
  pickDirectory,
  pickOpenFilePath,
  pickSaveFilePath,
  resetAppData,
  saveAppSettings,
  setNativeFrame,
  sweepTempFiles,
  verifyOfflineUpdateFile,
} from "@/services/tauri";
import { useAppStore } from "@/stores/appStore";
import { useIdentityStore } from "@/stores/identityStore";
import { useThemeStore } from "@/stores/themeStore";
import { useToastStore } from "@/stores/toastStore";
import styles from "./WorkflowPage.module.css";

export function SettingsPage() {
  const themeMode = useThemeStore((s) => s.mode);
  const resolvedTheme = useThemeStore((s) => s.resolved);
  const setThemeMode = useThemeStore((s) => s.setMode);
  const nativeFrameEnabled = useAppStore((s) => s.nativeFrameEnabled);
  const setNativeFrameEnabled = useAppStore((s) => s.setNativeFrameEnabled);
  const runtimeInfo = useAppStore((s) => s.runtimeInfo);
  const settings = useAppStore((s) => s.settings) ?? DEFAULT_APP_SETTINGS;
  const setSettings = useAppStore((s) => s.setSettings);
  const setRecentOperations = useAppStore((s) => s.setRecentOperations);
  const setOnboardingOpen = useAppStore((s) => s.setOnboardingOpen);
  const refreshIdentities = useIdentityStore((s) => s.refreshAll);
  const pushToast = useToastStore((s) => s.push);

  const [updateCheck, setUpdateCheck] = useState<OfflineUpdateCheckResult | null>(null);
  const [resetModalOpen, setResetModalOpen] = useState(false);
  const [resetConfirmText, setResetConfirmText] = useState("");
  const [resetting, setResetting] = useState(false);

  const persistSettings = async (patch: Partial<AppSettings>, toastTitle?: string) => {
    const next: AppSettings = { ...settings, ...patch };
    setSettings(next);
    try {
      const saved = await saveAppSettings(next);
      setSettings(saved);
      if (toastTitle) {
        pushToast({ tone: "success", title: toastTitle });
      }
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: "Could not save setting", description: sakErr.message });
    }
  };

  const handleToggleNativeFrame = async () => {
    const next = !nativeFrameEnabled;
    await setNativeFrame(next);
    setNativeFrameEnabled(next);
    pushToast({
      tone: "info",
      title: next ? "Native window frame enabled" : "Custom titlebar enabled",
    });
  };

  const handleSweepTemp = async () => {
    const count = await sweepTempFiles();
    pushToast({
      tone: "success",
      title: "Staging cleanup complete",
      description: `Removed ${String(count)} stale temporary artifact(s).`,
    });
  };

  const handleExportDiagnostics = async () => {
    const dest = await pickSaveFilePath("Export Sanitized Diagnostics", "sakrypt-diagnostics.json", [
      { name: "JSON Diagnostics (.json)", extensions: ["json"] },
    ]);
    if (!dest) return;
    await exportDiagnosticsFile(dest);
    pushToast({ tone: "success", title: "Diagnostics exported cleanly", description: dest });
  };

  const handleVerifyOfflineUpdate = async () => {
    const chosen = await pickOpenFilePath("Inspect Signed .sakupdate Package", [
      { name: "SAKRYPT Offline Update (.sakupdate)", extensions: ["sakupdate", "json"] },
    ]);
    if (!chosen) return;
    try {
      const res = await verifyOfflineUpdateFile(chosen);
      setUpdateCheck(res);
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: `Invalid .sakupdate (${sakErr.code})`, description: sakErr.message });
    }
  };

  const handleConfirmReset = async () => {
    setResetting(true);
    try {
      await resetAppData(resetConfirmText.trim());
      setRecentOperations([]);
      await refreshIdentities();
      setResetModalOpen(false);
      setResetConfirmText("");
      pushToast({
        tone: "info",
        title: "All local SAKRYPT storage wiped",
        description: "SQLite tables, contacts, history, and local DPAPI key blobs cleared.",
      });
    } catch (err) {
      const sakErr = parseSakError(err);
      pushToast({ tone: "error", title: "Reset failed", description: sakErr.message });
    } finally {
      setResetting(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Settings"
        description="Appearance, cryptographic defaults, sanitized privacy logs, offline updates, and diagnostics."
        badge={<Badge tone="neutral">Offline Only</Badge>}
      />

      <div className="sak-stagger" style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        <Card title="Appearance" subtitle="Instant theme switching persisted pre-paint">
          <div className={styles.between}>
            <div>
              <div style={{ fontWeight: 500 }}>Color Theme</div>
              <p className="text-caption">
                Active surface: {resolvedTheme === "dark" ? "Graphite Night (Dark)" : "Daylight (Light)"}
              </p>
            </div>
            <SegmentedControl<ThemeMode>
              ariaLabel="Select color theme"
              value={themeMode}
              onChange={(mode) => {
                setThemeMode(mode);
                void persistSettings({ theme: mode });
              }}
              options={[
                { value: "dark", label: "Dark", icon: <Moon size={14} /> },
                { value: "light", label: "Light", icon: <Sun size={14} /> },
                { value: "auto", label: "Auto", icon: <Monitor size={14} /> },
              ]}
            />
          </div>
        </Card>

        <Card title="Cryptographic & Streaming Defaults" subtitle="Applied automatically across Encrypt, Decrypt, and Vaults">
          <div className={styles.stack}>
            <div>
              <label className={styles.fieldLabel}>Default Streaming Chunk Size</label>
              <SegmentedControl<"1" | "2" | "4" | "8" | "16">
                ariaLabel="Default chunk size"
                value={String(settings.chunkSizeMiB) as "1" | "2" | "4" | "8" | "16"}
                onChange={(v) =>
                  void persistSettings({ chunkSizeMiB: Number(v) as ChunkSizeMiB }, "Default chunk size saved")
                }
                options={[
                  { value: "1", label: "1 MiB" },
                  { value: "2", label: "2 MiB" },
                  { value: "4", label: "4 MiB" },
                  { value: "8", label: "8 MiB" },
                  { value: "16", label: "16 MiB" },
                ]}
              />
            </div>

            <div>
              <label className={styles.fieldLabel}>Default Argon2id Preset</label>
              <SegmentedControl<ArgonPreset>
                ariaLabel="Default Argon2id preset"
                value={settings.argonPreset}
                onChange={(argonPreset) => void persistSettings({ argonPreset }, "Default Argon2id preset saved")}
                options={[
                  { value: "fast", label: "Fast (~69ms)" },
                  { value: "standard", label: "Standard (~641ms)" },
                  { value: "paranoid", label: "Paranoid (~1.2s)" },
                ]}
              />
            </div>

            <div className={styles.row}>
              <div style={{ flex: 1, minWidth: "240px" }}>
                <Input
                  label="Default Output Folder (Optional)"
                  placeholder="Uses source parent directory when blank"
                  value={settings.defaultOutputDir ?? ""}
                  onChange={(e) => void persistSettings({ defaultOutputDir: e.target.value || null })}
                />
              </div>
              <div style={{ marginTop: "22px" }}>
                <Button
                  variant="secondary"
                  onClick={() =>
                    void pickDirectory("Select Default Output Folder").then((dir) => {
                      if (dir) void persistSettings({ defaultOutputDir: dir }, "Default folder updated");
                    })
                  }
                >
                  Browse…
                </Button>
              </div>
            </div>

            <label className={styles.toggleLabel}>
              <input
                type="checkbox"
                checked={settings.privacyModeDefault}
                onChange={(e) => void persistSettings({ privacyModeDefault: e.target.checked })}
              />
              <span>Enable <strong>Privacy Mode</strong> by default on the Encrypt workflow</span>
            </label>
          </div>
        </Card>

        <Card title="History & Hygiene" subtitle="Control local activity logging in SQLite">
          <div className={styles.stack}>
            <label className={styles.toggleLabel}>
              <input
                type="checkbox"
                checked={settings.historyEnabled}
                onChange={(e) => void persistSettings({ historyEnabled: e.target.checked })}
              />
              <span>Record sanitized operation history (timestamps, sizes, outcomes)</span>
            </label>
            <label className={styles.toggleLabel}>
              <input
                type="checkbox"
                disabled={!settings.historyEnabled}
                checked={settings.historyIncludeNames}
                onChange={(e) => void persistSettings({ historyIncludeNames: e.target.checked })}
              />
              <span>Include summary counts/basenames outside Privacy Mode</span>
            </label>
            <div className={styles.row}>
              <Button
                size="sm"
                variant="secondary"
                onClick={() =>
                  void clearOperations().then(() => {
                    setRecentOperations([]);
                    pushToast({ tone: "info", title: "Local history cleared" });
                  })
                }
              >
                Clear Operation History
              </Button>
            </div>
          </div>
        </Card>

        <Card title="Window, Tray & Walkthrough" subtitle="Desktop shell preferences">
          <div className={styles.stack}>
            <div className={styles.between}>
              <div>
                <div style={{ fontWeight: 500 }}>Window Frame Mode</div>
                <p className="text-caption">
                  Switch to native Windows decorations if needed.
                </p>
              </div>
              <Button variant="secondary" onClick={() => void handleToggleNativeFrame()}>
                {nativeFrameEnabled ? "Use Custom Titlebar" : "Use Native Frame"}
              </Button>
            </div>

            <label className={styles.toggleLabel}>
              <input
                type="checkbox"
                checked={settings.minimizeToTrayOnClose}
                onChange={(e) =>
                  void persistSettings({ minimizeToTrayOnClose: e.target.checked }, "Tray preference saved")
                }
              />
              <span>Minimize to system tray when closing window</span>
            </label>

            <div>
              <label className={styles.fieldLabel}>Vault Inactivity Auto-Lock Timeout</label>
              <SegmentedControl<"5" | "15" | "30" | "60">
                ariaLabel="Vault inactivity auto-lock timeout"
                value={
                  (["5", "15", "30", "60"].includes(String(settings.autoLockMinutes))
                    ? String(settings.autoLockMinutes)
                    : "15") as "5" | "15" | "30" | "60"
                }
                onChange={(v) =>
                  void persistSettings({ autoLockMinutes: Number(v) }, "Auto-lock timeout saved")
                }
                options={[
                  { value: "5", label: "5 min" },
                  { value: "15", label: "15 min" },
                  { value: "30", label: "30 min" },
                  { value: "60", label: "60 min" },
                ]}
              />
            </div>

            <div>
              <Button
                size="sm"
                variant="secondary"
                icon={<Compass size={14} />}
                onClick={() => setOnboardingOpen(true)}
              >
                Re-run Welcome Tour
              </Button>
            </div>
          </div>
        </Card>

        <Card title="Offline Updates, Storage & Diagnostics" subtitle="Zero network calls — signed .sakupdate verification & sanitized logs">
          <div className={styles.stack}>
            <div className="mono text-caption">
              App Version: {runtimeInfo?.appVersion ?? "1.0.0"} · Profile: {runtimeInfo?.profileId ?? "PQ1"} ·{" "}
              {runtimeInfo?.portableMode ? "Portable USB Mode" : "Standard AppData"}
            </div>
            <div className="mono text-caption" style={{ wordBreak: "break-all" }}>
              Data Root: {runtimeInfo?.dataDir ?? "Resolving…"}
            </div>
            <div className={styles.row}>
              <Button
                variant="secondary"
                size="sm"
                icon={<PackageCheck size={14} />}
                onClick={() => void handleVerifyOfflineUpdate()}
              >
                Verify .sakupdate Package
              </Button>
              <Button
                variant="secondary"
                size="sm"
                icon={<Download size={14} />}
                onClick={() => void handleExportDiagnostics()}
              >
                Export Diagnostics JSON
              </Button>
              <Button
                variant="secondary"
                size="sm"
                icon={<Trash2 size={14} />}
                onClick={() => void handleSweepTemp()}
              >
                Sweep Stale Temp Files
              </Button>
              <Button
                variant="danger"
                size="sm"
                icon={<AlertTriangle size={14} />}
                onClick={() => setResetModalOpen(true)}
              >
                Reset Local Storage…
              </Button>
            </div>

            {updateCheck && (
              <Banner
                tone={updateCheck.valid ? "success" : "danger"}
                title={
                  updateCheck.valid
                    ? `Verified Update v${updateCheck.packageVersion}`
                    : `Update Rejected (${updateCheck.packageVersion})`
                }
              >
                {updateCheck.message}
              </Banner>
            )}
          </div>
        </Card>
      </div>

      <Modal
        open={resetModalOpen}
        onClose={() => setResetModalOpen(false)}
        title="Reset All Local SAKRYPT Data?"
        description="Deletes all local SAK IDs, DPAPI key blobs, contacts, history, and settings"
      >
        <div className={styles.stack}>
          <Banner tone="danger" title="Irreversible unless backed up">
            Any local SAK ID without an offline Key Guardian `.sakkey` backup will be permanently unrecoverable.
          </Banner>
          <Input
            label="Type RESET SAKRYPT to confirm"
            value={resetConfirmText}
            onChange={(e) => setResetConfirmText(e.target.value)}
            placeholder="RESET SAKRYPT"
          />
          <div className={styles.between}>
            <Button variant="ghost" onClick={() => setResetModalOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              loading={resetting}
              disabled={resetConfirmText.trim() !== "RESET SAKRYPT"}
              onClick={() => void handleConfirmReset()}
            >
              Wipe Local Data Now
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
