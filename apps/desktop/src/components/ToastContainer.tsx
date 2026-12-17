import { useEffect, useRef, useState, type ReactElement } from "react";
import { AlertTriangle, CheckCircle2, Info, ShieldAlert, X } from "lucide-react";
import { useToastStore, type ToastItem, type ToastTone } from "@/stores/toastStore";
import { cx } from "@/utils/cx";
import styles from "./ToastContainer.module.css";

const TONE_ICONS: Record<ToastTone, ReactElement> = {
  success: <CheckCircle2 size={16} strokeWidth={1.75} aria-hidden="true" />,
  warning: <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />,
  error: <ShieldAlert size={16} strokeWidth={1.75} aria-hidden="true" />,
  info: <Info size={16} strokeWidth={1.75} aria-hidden="true" />,
};

function ToastRow({ item, onDismiss }: { item: ToastItem; onDismiss: (id: string) => void }) {
  const [hovered, setHovered] = useState(false);
  const [progress, setProgress] = useState(1);
  const remainingRef = useRef(item.durationMs);
  const lastFrameRef = useRef<number | null>(null);

  useEffect(() => {
    let rafId = 0;

    const tick = (now: number) => {
      if (lastFrameRef.current === null) {
        lastFrameRef.current = now;
      }
      const delta = now - lastFrameRef.current;
      lastFrameRef.current = now;

      if (!hovered) {
        remainingRef.current = Math.max(0, remainingRef.current - delta);
        setProgress(remainingRef.current / item.durationMs);
        if (remainingRef.current <= 0) {
          onDismiss(item.id);
          return;
        }
      }
      rafId = requestAnimationFrame(tick);
    };

    rafId = requestAnimationFrame(tick);
    return () => {
      cancelAnimationFrame(rafId);
      lastFrameRef.current = null;
    };
  }, [hovered, item.durationMs, item.id, onDismiss]);

  return (
    <div
      className={cx(styles.toast, styles[item.tone])}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      role="status"
    >
      <div className={styles.left}>
        <span className={styles.icon}>{TONE_ICONS[item.tone]}</span>
        <div>
          <div className={styles.title}>{item.title}</div>
          {item.description && <div className={styles.desc}>{item.description}</div>}
        </div>
      </div>
      <button
        type="button"
        className={styles.close}
        onClick={() => onDismiss(item.id)}
        aria-label="Dismiss notification"
      >
        <X size={14} strokeWidth={1.75} />
      </button>
      <div className={styles.progressTrack} aria-hidden="true">
        <div
          className={styles.progressFill}
          style={{ transform: `scaleX(${String(progress)})` }}
        />
      </div>
    </div>
  );
}

export function ToastContainer() {
  const toasts = useToastStore((s) => s.toasts);
  const dismiss = useToastStore((s) => s.dismiss);

  return (
    <div className={styles.stack} aria-live="polite" aria-relevant="additions removals">
      {toasts.map((item) => (
        <ToastRow key={item.id} item={item} onDismiss={dismiss} />
      ))}
    </div>
  );
}
