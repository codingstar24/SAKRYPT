import { cx } from "@/utils/cx";
import styles from "./Skeleton.module.css";

export interface SkeletonProps {
  width?: string;
  height?: string;
  className?: string;
}

export function Skeleton({ width = "100%", height = "16px", className }: SkeletonProps) {
  return (
    <div
      className={cx(styles.skeleton, className)}
      style={{ width, height }}
      aria-hidden="true"
    />
  );
}
