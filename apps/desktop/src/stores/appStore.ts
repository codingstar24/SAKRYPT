import { create } from "zustand";
import type { SystemRuntimeInfo } from "@sakrypt/shared";

const SIDEBAR_STORAGE_KEY = "sakrypt.sidebarCollapsed";

function readSidebarCollapsed(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  try {
    return window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

export type DocTopicId =
  | "philosophy"
  | "pq1-profile"
  | "fingerprints"
  | "argon2id"
  | "privacy-mode"
  | "offline-guarantee"
  | "limitations";

interface AppStore {
  sidebarCollapsed: boolean;
  commandPaletteOpen: boolean;
  nativeFrameEnabled: boolean;
  docsTopic: DocTopicId | null;
  runtimeInfo: SystemRuntimeInfo | null;
  vaultsLockedAt: number | null;
  toggleSidebar: () => void;
  setSidebarCollapsed: (collapsed: boolean) => void;
  setCommandPaletteOpen: (open: boolean) => void;
  setNativeFrameEnabled: (enabled: boolean) => void;
  openDocs: (topic: DocTopicId) => void;
  closeDocs: () => void;
  setRuntimeInfo: (info: SystemRuntimeInfo) => void;
  markVaultsLocked: () => void;
}

export const useAppStore = create<AppStore>((set) => ({
  sidebarCollapsed: readSidebarCollapsed(),
  commandPaletteOpen: false,
  nativeFrameEnabled: false,
  docsTopic: null,
  runtimeInfo: null,
  vaultsLockedAt: null,
  toggleSidebar: () =>
    set((state) => {
      const next = !state.sidebarCollapsed;
      try {
        window.localStorage.setItem(SIDEBAR_STORAGE_KEY, next ? "1" : "0");
      } catch {
        // Ignore storage restrictions
      }
      return { sidebarCollapsed: next };
    }),
  setSidebarCollapsed: (collapsed) => {
    try {
      window.localStorage.setItem(SIDEBAR_STORAGE_KEY, collapsed ? "1" : "0");
    } catch {
      // Ignore storage restrictions
    }
    set({ sidebarCollapsed: collapsed });
  },
  setCommandPaletteOpen: (open) => set({ commandPaletteOpen: open }),
  setNativeFrameEnabled: (enabled) => set({ nativeFrameEnabled: enabled }),
  openDocs: (topic) => set({ docsTopic: topic }),
  closeDocs: () => set({ docsTopic: null }),
  setRuntimeInfo: (info) => set({ runtimeInfo: info }),
  markVaultsLocked: () => set({ vaultsLockedAt: Date.now() }),
}));
