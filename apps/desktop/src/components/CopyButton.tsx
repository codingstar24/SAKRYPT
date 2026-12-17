import { useEffect, useState } from "react";
import { Check, Copy } from "lucide-react";
import { cx } from "@/utils/cx";
import styles from "./CopyButton.module.css";

export interface CopyButtonProps {
  value: string;
  label?: string;
  onCopied?: () => void;
}

export function CopyButton({ value, label = "Copy", onCopied }: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1200);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      onCopied?.();
    } catch {
      // Fallback if clipboard API unavailable
    }
  };

  return (
    <button
      type="button"
      className={cx(styles.btn, copied && styles.copied)}
      onClick={() => void handleCopy()}
      aria-label={copied ? "Copied" : label}
    >
      {copied ? (
        <Check size={13} strokeWidth={2} className={styles.checkIcon} aria-hidden="true" />
      ) : (
        <Copy size={13} strokeWidth={1.6} aria-hidden="true" />
      )}
      <span>{copied ? "Copied" : label}</span>
    </button>
  );
}
