import { useState, type ReactNode } from "react";
import styles from "./VirtualList.module.css";

export interface VirtualListProps<T> {
  items: readonly T[];
  rowHeight: number;
  height: number;
  overscan?: number;
  ariaLabel: string;
  getKey: (item: T, index: number) => string;
  renderRow: (item: T, index: number) => ReactNode;
}

export function VirtualList<T>({
  items,
  rowHeight,
  height,
  overscan = 6,
  ariaLabel,
  getKey,
  renderRow,
}: VirtualListProps<T>) {
  const [scrollTop, setScrollTop] = useState(0);

  const totalHeight = items.length * rowHeight;
  const startIndex = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
  const visibleCount = Math.ceil(height / rowHeight) + overscan * 2;
  const endIndex = Math.min(items.length, startIndex + visibleCount);

  const visibleSlice: Array<{ item: T; index: number }> = [];
  for (let i = startIndex; i < endIndex; i += 1) {
    const item = items[i];
    if (item !== undefined) {
      visibleSlice.push({ item, index: i });
    }
  }

  return (
    <div
      className={styles.viewport}
      style={{ height: `${String(height)}px` }}
      role="list"
      aria-label={ariaLabel}
      onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
    >
      <div className={styles.spacer} style={{ height: `${String(totalHeight)}px` }}>
        {visibleSlice.map(({ item, index }) => (
          <div
            key={getKey(item, index)}
            role="listitem"
            className={styles.row}
            style={{
              height: `${String(rowHeight)}px`,
              transform: `translate3d(0, ${String(index * rowHeight)}px, 0)`,
            }}
          >
            {renderRow(item, index)}
          </div>
        ))}
      </div>
    </div>
  );
}
