import { evaluatePasswordStrength } from "@/services/passwordStrength";
import { cx } from "@/utils/cx";
import styles from "./PasswordStrengthMeter.module.css";

export interface PasswordStrengthMeterProps {
  password: string;
}

export function PasswordStrengthMeter({ password }: PasswordStrengthMeterProps) {
  const result = evaluatePasswordStrength(password);
  const toneClass =
    result.score <= 1
      ? styles.weak
      : result.score === 2
        ? styles.fair
        : result.score === 3
          ? styles.strong
          : styles.veryStrong;

  return (
    <div className={styles.wrap} aria-live="polite">
      <div className={styles.bars} aria-hidden="true">
        {[1, 2, 3, 4].map((level) => (
          <div
            key={level}
            className={cx(styles.bar, result.score >= level && toneClass)}
          />
        ))}
      </div>
      <div className={styles.metaRow}>
        <span>Strength: {result.label}</span>
        <span className="tnum mono">~{String(result.estimatedBits)} bits</span>
      </div>
      <div className={styles.feedback}>{result.feedback}</div>
    </div>
  );
}
