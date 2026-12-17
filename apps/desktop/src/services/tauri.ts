import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { SystemRuntimeInfoSchema, type SystemRuntimeInfo } from "@sakrypt/shared";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && typeof window.__TAURI_INTERNALS__ !== "undefined";
}

export async function fetchRuntimeInfo(): Promise<SystemRuntimeInfo> {
  if (!isTauriRuntime()) {
    return {
      appVersion: "1.0.0",
      profileId: "PQ1",
      platform: "web-preview",
      portableMode: false,
      dataDir: "(Tauri desktop runtime required for local storage)",
      logsDir: "(Tauri desktop runtime required)",
      offlineEnforced: true,
      auditedNotice:
        "Experimental software — not yet independently audited. Never claim absolute security.",
    };
  }
  const raw = await invoke<unknown>("get_runtime_info");
  return SystemRuntimeInfoSchema.parse(raw);
}

export async function sweepTempFiles(): Promise<number> {
  if (!isTauriRuntime()) {
    return 0;
  }
  return invoke<number>("sweep_temp_files");
}

export async function setNativeFrame(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) {
    return;
  }
  await invoke("set_native_frame", { enabled });
}

export async function setMinimizeToTray(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) {
    return;
  }
  await invoke("set_minimize_to_tray", { enabled });
}

export async function lockAllVaultsCommand(): Promise<void> {
  if (!isTauriRuntime()) {
    return;
  }
  await invoke("lock_all_vaults");
}

export async function windowMinimize(): Promise<void> {
  if (!isTauriRuntime()) return;
  await getCurrentWindow().minimize();
}

export async function windowToggleMaximize(): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  const win = getCurrentWindow();
  await win.toggleMaximize();
  return win.isMaximized();
}

export async function windowIsMaximized(): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return getCurrentWindow().isMaximized();
}

export async function windowClose(): Promise<void> {
  if (!isTauriRuntime()) return;
  await getCurrentWindow().close();
}
