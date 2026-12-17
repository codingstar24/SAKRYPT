import { CopyButton } from "./CopyButton";
import styles from "./FingerprintDisplay.module.css";

export interface FingerprintDisplayProps {
  fingerprint: string;
  compact?: boolean;
  revealAnimated?: boolean;
  scanSweep?: boolean;
}

export function formatFingerprintGroups(hex: string): string[] {
  const clean = hex.replace(/\s+/g, "").toUpperCase();
  const groups: string[] = [];
  for (let i = 0; i < clean.length; i += 8) {
    groups.push(clean.slice(i, i + 8));
  }
  return groups;
}

export function FingerprintDisplay({
  fingerprint,
  compact = false,
  revealAnimated = false,
  scanSweep = false,
}: FingerprintDisplayProps) {
  const groups = formatFingerprintGroups(compact ? fingerprint.slice(0, 16) : fingerprint);

  return (
    <div className={styles.wrap}>
      {scanSweep && <div className={styles.scanOverlay} aria-hidden="true" />}
      <div className={styles.groups} aria-label={`Fingerprint ${groups.join(" ")}`}>
        {groups.map((chunk, idx) => (
          <span
            key={`${chunk}-${String(idx)}`}
            className={revealAnimated ? styles.group : undefined}
            style={revealAnimated ? { animationDelay: `${String(idx * 40)}ms` } : undefined}
          >
            {chunk}
          </span>
        ))}
      </div>
      <CopyButton value={groups.join(" ")} label="Copy" />
    </div>
  );
}
