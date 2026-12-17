import { useState } from "react";
import { HelpCircle } from "lucide-react";
import { useAppStore, type DocTopicId } from "@/stores/appStore";
import styles from "./Tooltip.module.css";

export interface TooltipProps {
  text: string;
  docTopic?: DocTopicId;
  label?: string;
}

export function Tooltip({ text, docTopic, label = "Explain cryptographic term" }: TooltipProps) {
  const [open, setOpen] = useState(false);
  const openDocs = useAppStore((s) => s.openDocs);

  return (
    <span
      className={styles.wrap}
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        className={styles.trigger}
        aria-label={label}
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
        onBlur={() => setOpen(false)}
      >
        <HelpCircle size={14} strokeWidth={1.6} aria-hidden="true" />
      </button>
      {open && (
        <span className={styles.popover} role="tooltip">
          <span>{text}</span>
          {docTopic && (
            <button
              type="button"
              className={styles.learnMore}
              onMouseDown={(e) => {
                e.preventDefault();
                openDocs(docTopic);
                setOpen(false);
              }}
            >
              Learn more in offline docs
            </button>
          )}
        </span>
      )}
    </span>
  );
}
