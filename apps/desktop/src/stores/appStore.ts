import { create } from "zustand";
import type {
  AppSettings,
  OperationHistoryItem,
  SystemRuntimeInfo,
} from "@sakrypt/shared";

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
  settings: AppSettings | null;
  recentOperations: OperationHistoryItem[];
  vaultsLockedAt: number | null;
  onboardingOpen: boolean;
  pendingEncryptPaths: string[];
  pendingDecryptPath: string | null;
  pendingSigPath: string | null;
  toggleSidebar: () => void;
  setSidebarCollapsed: (collapsed: boolean) => void;
  setCommandPaletteOpen: (open: boolean) => void;
  setNativeFrameEnabled: (enabled: boolean) => void;
  openDocs: (topic: DocTopicId) => void;
  closeDocs: () => void;
  setRuntimeInfo: (info: SystemRuntimeInfo) => void;
  setSettings: (settings: AppSettings) => void;
  setRecentOperations: (ops: OperationHistoryItem[]) => void;
  setOnboardingOpen: (open: boolean) => void;
  setPendingEncryptPaths: (paths: string[]) => void;
  setPendingDecryptPath: (path: string | null) => void;
  setPendingSigPath: (path: string | null) => void;
  markVaultsLocked: () => void;
}

export const useAppStore = create<AppStore>((set) => ({
  sidebarCollapsed: readSidebarCollapsed(),
  commandPaletteOpen: false,
  nativeFrameEnabled: false,
  docsTopic: null,
  runtimeInfo: null,
  settings: null,
  recentOperations: [],
  vaultsLockedAt: null,
  onboardingOpen: false,
  pendingEncryptPaths: [],
  pendingDecryptPath: null,
  pendingSigPath: null,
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
  setSettings: (settings) => set({ settings }),
  setRecentOperations: (recentOperations) => set({ recentOperations }),
  setOnboardingOpen: (onboardingOpen) => set({ onboardingOpen }),
  setPendingEncryptPaths: (pendingEncryptPaths) => set({ pendingEncryptPaths }),
  setPendingDecryptPath: (pendingDecryptPath) => set({ pendingDecryptPath }),
  setPendingSigPath: (pendingSigPath) => set({ pendingSigPath }),
  markVaultsLocked: () => set({ vaultsLockedAt: Date.now() }),
}));
