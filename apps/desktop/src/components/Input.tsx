import { useId, type InputHTMLAttributes, type ReactNode } from "react";
import { cx } from "@/utils/cx";
import styles from "./Input.module.css";

export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  hint?: string;
  error?: string | null;
  mono?: boolean;
  rightSlot?: ReactNode;
}

export function Input({
  label,
  hint,
  error,
  mono = false,
  rightSlot,
  id,
  className,
  ...rest
}: InputProps) {
  const autoId = useId();
  const inputId = id ?? autoId;
  const descId = `${inputId}-desc`;

  return (
    <div className={cx(styles.field, Boolean(error) && styles.hasError, className)}>
      {(label || rightSlot) && (
        <div className={styles.labelRow}>
          {label && (
            <label htmlFor={inputId} className={styles.label}>
              {label}
            </label>
          )}
          {rightSlot}
        </div>
      )}
      <div className={styles.inputWrap}>
        <input
          id={inputId}
          aria-invalid={Boolean(error)}
          aria-describedby={error || hint ? descId : undefined}
          className={cx(styles.input, mono && styles.inputMono)}
          {...rest}
        />
      </div>
      {error ? (
        <span id={descId} className={styles.errorText} role="alert">
          {error}
        </span>
      ) : hint ? (
        <span id={descId} className={styles.hintText}>
          {hint}
        </span>
      ) : null}
    </div>
  );
}
