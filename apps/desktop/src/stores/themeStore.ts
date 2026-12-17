import { create } from "zustand";
import type { ThemeMode } from "@sakrypt/shared";

const THEME_STORAGE_KEY = "sakrypt.theme";

function resolveTheme(mode: ThemeMode): "dark" | "light" {
  if (mode === "auto") {
    if (
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: light)").matches
    ) {
      return "light";
    }
    return "dark";
  }
  return mode;
}

function readInitialMode(): ThemeMode {
  if (typeof window === "undefined") {
    return "dark";
  }
  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (raw === "dark" || raw === "light" || raw === "auto") {
      return raw;
    }
  } catch {
    return "dark";
  }
  return "dark";
}

function applyResolvedTheme(resolved: "dark" | "light"): void {
  if (typeof document === "undefined") {
    return;
  }
  document.documentElement.setAttribute("data-theme", resolved);
  document.documentElement.style.colorScheme = resolved;
}

interface ThemeStore {
  mode: ThemeMode;
  resolved: "dark" | "light";
  setMode: (mode: ThemeMode) => void;
  syncFromSystem: () => void;
}

const initialMode = readInitialMode();
const initialResolved = resolveTheme(initialMode);
applyResolvedTheme(initialResolved);

export const useThemeStore = create<ThemeStore>((set, get) => ({
  mode: initialMode,
  resolved: initialResolved,
  setMode: (mode) => {
    const resolved = resolveTheme(mode);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, mode);
    } catch {
      // Ignore storage quota / restricted environment errors
    }
    applyResolvedTheme(resolved);
    set({ mode, resolved });
  },
  syncFromSystem: () => {
    const { mode } = get();
    if (mode === "auto") {
      const resolved = resolveTheme("auto");
      applyResolvedTheme(resolved);
      set({ resolved });
    }
  },
}));
