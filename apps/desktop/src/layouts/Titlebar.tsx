import { useEffect, useState } from "react";
import { Copy, Minus, Search, Shield, Square, X } from "lucide-react";
import { useAppStore } from "@/stores/appStore";
import {
  windowClose,
  windowIsMaximized,
  windowMinimize,
  windowToggleMaximize,
} from "@/services/tauri";
import { cx } from "@/utils/cx";
import styles from "./Titlebar.module.css";

export function Titlebar() {
  const nativeFrameEnabled = useAppStore((s) => s.nativeFrameEnabled);
  const setCommandPaletteOpen = useAppStore((s) => s.setCommandPaletteOpen);
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    void windowIsMaximized().then(setMaximized);
  }, []);

  if (nativeFrameEnabled) {
    return null;
  }

  return (
    <header className={styles.titlebar} data-tauri-drag-region>
      <div className={styles.left} data-tauri-drag-region>
        <div className={styles.brand} data-tauri-drag-region>
          <Shield className={styles.mark} strokeWidth={1.75} aria-hidden="true" />
          <span>SAKRYPT</span>
        </div>
        <span className={styles.statusPill} title="Zero network access enforced">
          <span className={styles.dot} aria-hidden="true" />
          <span>Offline · PQ1</span>
        </span>
      </div>

      <button
        type="button"
        className={styles.centerBtn}
        onClick={() => setCommandPaletteOpen(true)}
        aria-label="Open command palette"
      >
        <Search size={13} strokeWidth={1.6} aria-hidden="true" />
        <span>Search commands or jump to…</span>
        <kbd className={styles.kbd}>Ctrl+K</kbd>
      </button>

      <div className={styles.controls}>
        <button
          type="button"
          className={styles.winBtn}
          onClick={() => void windowMinimize()}
          aria-label="Minimize window"
        >
          <Minus size={14} strokeWidth={1.6} />
        </button>
        <button
          type="button"
          className={styles.winBtn}
          onClick={() => void windowToggleMaximize().then(setMaximized)}
          aria-label={maximized ? "Restore window" : "Maximize window"}
        >
          {maximized ? (
            <Copy size={12} strokeWidth={1.6} />
          ) : (
            <Square size={12} strokeWidth={1.6} />
          )}
        </button>
        <button
          type="button"
          className={cx(styles.winBtn, styles.winClose)}
          onClick={() => void windowClose()}
          aria-label="Close window"
        >
          <X size={14} strokeWidth={1.6} />
        </button>
      </div>
    </header>
  );
}
