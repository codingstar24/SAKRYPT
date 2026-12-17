import styles from "./ProgressMeter.module.css";

export interface ProgressMeterProps {
  fraction: number;
  label: string;
  speedLabel?: string;
  etaLabel?: string;
  detail?: string | null;
}

export function ProgressMeter({
  fraction,
  label,
  speedLabel,
  etaLabel,
  detail,
}: ProgressMeterProps) {
  const clamped = Math.max(0, Math.min(1, Number.isFinite(fraction) ? fraction : 0));
  const pct = Math.round(clamped * 100);

  return (
    <div className={styles.wrap} aria-live="polite">
      <div className={styles.meta}>
        <span style={{ fontWeight: 600, color: "var(--text-primary)" }}>{label}</span>
        <span className="mono tnum">{String(pct)}%</span>
      </div>
      <div
        className={styles.track}
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={pct}
      >
        <div
          className={styles.fill}
          style={{ transform: `scaleX(${clamped.toFixed(4)})` }}
        />
      </div>
      <div className={styles.meta}>
        <span>{detail ?? "Processing chunks…"}</span>
        <span className="mono tnum">
          {speedLabel ?? ""}
          {speedLabel && etaLabel ? " · " : ""}
          {etaLabel ?? ""}
        </span>
      </div>
    </div>
  );
}

export function AnimatedSuccessCheckmark() {
  return (
    <svg className={styles.checkSvg} viewBox="0 0 44 44" aria-hidden="true">
      <circle className={styles.checkCircle} cx="22" cy="22" r="20" />
      <path className={styles.checkPath} d="M14 22.5 L19.5 28 L30.5 16.5" />
    </svg>
  );
}
