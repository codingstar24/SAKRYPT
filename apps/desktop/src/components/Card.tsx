import type { HTMLAttributes, ReactNode } from "react";
import { cx } from "@/utils/cx";
import styles from "./Card.module.css";

export interface CardProps extends HTMLAttributes<HTMLDivElement> {
  title?: string;
  subtitle?: string;
  action?: ReactNode;
  interactive?: boolean;
  children: ReactNode;
}

export function Card({
  title,
  subtitle,
  action,
  interactive = false,
  children,
  className,
  ...rest
}: CardProps) {
  return (
    <section
      className={cx(styles.card, interactive && styles.interactive, className)}
      {...rest}
    >
      {(title || subtitle || action) && (
        <header className={styles.header}>
          <div>
            {title && <h3 className={styles.title}>{title}</h3>}
            {subtitle && <p className={styles.subtitle}>{subtitle}</p>}
          </div>
          {action}
        </header>
      )}
      {children}
    </section>
  );
}
