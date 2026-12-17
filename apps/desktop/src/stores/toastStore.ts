import { create } from "zustand";

export type ToastTone = "success" | "warning" | "error" | "info";

export interface ToastItem {
  id: string;
  tone: ToastTone;
  title: string;
  description?: string;
  durationMs: number;
  createdAt: number;
}

interface ToastStore {
  toasts: ToastItem[];
  push: (toast: Omit<ToastItem, "id" | "createdAt" | "durationMs"> & { durationMs?: number }) => string;
  dismiss: (id: string) => void;
  clear: () => void;
}

let toastSeq = 0;

export const useToastStore = create<ToastStore>((set) => ({
  toasts: [],
  push: (toast) => {
    toastSeq += 1;
    const id = `toast-${String(toastSeq)}`;
    const item: ToastItem = {
      id,
      tone: toast.tone,
      title: toast.title,
      description: toast.description,
      durationMs: toast.durationMs ?? 4200,
      createdAt: Date.now(),
    };
    set((state) => ({
      toasts: [...state.toasts.slice(-4), item],
    }));
    return id;
  },
  dismiss: (id) => {
    set((state) => ({
      toasts: state.toasts.filter((t) => t.id !== id),
    }));
  },
  clear: () => set({ toasts: [] }),
}));
