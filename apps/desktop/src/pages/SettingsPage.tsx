import { Monitor, Moon, Sun, Trash2 } from "lucide-react";
import type { ThemeMode } from "@sakrypt/shared";
import { Badge, Button, Card, SegmentedControl } from "@/components";
import { PageHeader } from "@/components/PageHeader";
import { setNativeFrame, sweepTempFiles } from "@/services/tauri";
import { useAppStore } from "@/stores/appStore";
import { useThemeStore } from "@/stores/themeStore";
import { useToastStore } from "@/stores/toastStore";

export function SettingsPage() {
  const themeMode = useThemeStore((s) => s.mode);
  const resolvedTheme = useThemeStore((s) => s.resolved);
  const setThemeMode = useThemeStore((s) => s.setMode);
  const nativeFrameEnabled = useAppStore((s) => s.nativeFrameEnabled);
  const setNativeFrameEnabled = useAppStore((s) => s.setNativeFrameEnabled);
  const runtimeInfo = useAppStore((s) => s.runtimeInfo);
  const pushToast = useToastStore((s) => s.push);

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

  return (
    <div>
      <PageHeader
        title="Settings"
        description="Appearance, window behavior, local storage paths, and offline diagnostics."
        badge={<Badge tone="neutral">Offline Only</Badge>}
      />

      <div className="sak-stagger" style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        <Card title="Appearance" subtitle="Instant theme switching persisted pre-paint">
          <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: "16px" }}>
            <div>
              <div style={{ fontWeight: 500 }}>Color Theme</div>
              <p className="text-caption">
                Active surface: {resolvedTheme === "dark" ? "Graphite Night (Dark)" : "Daylight (Light)"}
              </p>
            </div>
            <SegmentedControl<ThemeMode>
              ariaLabel="Select color theme"
              value={themeMode}
              onChange={setThemeMode}
              options={[
                { value: "dark", label: "Dark", icon: <Moon size={14} /> },
                { value: "light", label: "Light", icon: <Sun size={14} /> },
                { value: "auto", label: "Auto", icon: <Monitor size={14} /> },
              ]}
            />
          </div>
        </Card>

        <Card title="Window & Shell" subtitle="Custom minimal titlebar with native OS frame fallback">
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "16px" }}>
            <div>
              <div style={{ fontWeight: 500 }}>Window Frame Mode</div>
              <p className="text-caption">
                Switch to native Windows titlebar decorations if required by your desktop environment.
              </p>
            </div>
            <Button variant="secondary" onClick={() => void handleToggleNativeFrame()}>
              {nativeFrameEnabled ? "Use Custom Titlebar" : "Use Native Frame"}
            </Button>
          </div>
        </Card>

        <Card title="Storage & Diagnostics" subtitle="Local-only runtime paths — zero remote telemetry">
          <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
            <div className="mono text-caption">
              App Version: {runtimeInfo?.appVersion ?? "1.0.0"} · Profile: {runtimeInfo?.profileId ?? "PQ1"}
            </div>
            <div className="mono text-caption">
              Data Root: {runtimeInfo?.dataDir ?? "Resolving…"}
            </div>
            <div>
              <Button variant="secondary" size="sm" icon={<Trash2 size={14} />} onClick={() => void handleSweepTemp()}>
                Sweep Stale Temp Files
              </Button>
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
