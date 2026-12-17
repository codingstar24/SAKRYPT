import type { ReactNode } from "react";
import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from "lucide-react";
import { cx } from "@/utils/cx";
import styles from "./Banner.module.css";

export type BannerTone = "warning" | "danger" | "info" | "success";

export interface BannerProps {
  tone: BannerTone;
  title: string;
  children?: ReactNode;
  action?: ReactNode;
  className?: string;
}

const ICONS: Record<BannerTone, ReactNode> = {
  warning: <AlertTriangle size={18} strokeWidth={1.6} aria-hidden="true" />,
  danger: <ShieldAlert size={18} strokeWidth={1.6} aria-hidden="true" />,
  info: <Info size={18} strokeWidth={1.6} aria-hidden="true" />,
  success: <CheckCircle2 size={18} strokeWidth={1.6} aria-hidden="true" />,
};

export function Banner({ tone, title, children, action, className }: BannerProps) {
  return (
    <div className={cx(styles.banner, styles[tone], className)} role="status">
      <div className={styles.left}>
        <span className={styles.icon}>{ICONS[tone]}</span>
        <div>
          <div className={styles.title}>{title}</div>
          {children && <div className={styles.body}>{children}</div>}
        </div>
      </div>
      {action}
    </div>
  );
}
