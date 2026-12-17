import type { ReactNode } from "react";
import { AlertTriangle, CheckCircle2, Info, Lock, ShieldAlert } from "lucide-react";
import { cx } from "@/utils/cx";
import styles from "./Badge.module.css";

export type BadgeTone = "success" | "warning" | "danger" | "accent" | "neutral";

export interface BadgeProps {
  tone?: BadgeTone;
  icon?: ReactNode;
  showDefaultIcon?: boolean;
  children: ReactNode;
  className?: string;
}

const DEFAULT_ICONS: Record<BadgeTone, ReactNode> = {
  success: <CheckCircle2 size={13} strokeWidth={1.75} aria-hidden="true" />,
  warning: <AlertTriangle size={13} strokeWidth={1.75} aria-hidden="true" />,
  danger: <ShieldAlert size={13} strokeWidth={1.75} aria-hidden="true" />,
  accent: <Lock size={13} strokeWidth={1.75} aria-hidden="true" />,
  neutral: <Info size={13} strokeWidth={1.75} aria-hidden="true" />,
};

export function Badge({
  tone = "neutral",
  icon,
  showDefaultIcon = true,
  children,
  className,
}: BadgeProps) {
  return (
    <span className={cx(styles.badge, styles[tone], className)}>
      {icon ?? (showDefaultIcon ? DEFAULT_ICONS[tone] : null)}
      <span>{children}</span>
    </span>
  );
}
