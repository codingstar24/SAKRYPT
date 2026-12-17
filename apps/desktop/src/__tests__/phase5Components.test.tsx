import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { AppSettingsSchema, InputPathSummarySchema } from "@sakrypt/shared";
import { VirtualList } from "@/components";
import { formatBytes, formatEtaMs, formatSpeedBps } from "@/utils/format";

describe("Phase 5 frontend virtualization and formatting utilities", () => {
  it("renders a 10,000-item list with bounded DOM nodes in VirtualList (§5 P7)", () => {
    const items = Array.from({ length: 10_000 }, (_, i) => ({
      id: `row-${String(i)}`,
      label: `Recipient ${String(i)}`,
    }));

    const { container } = render(
      <VirtualList
        items={items}
        rowHeight={48}
        height={240}
        ariaLabel="Large list"
        getKey={(item) => item.id}
        renderRow={(item) => <div>{item.label}</div>}
      />,
    );

    const renderedItems = container.querySelectorAll('[role="listitem"]');
    expect(renderedItems.length).toBeLessThan(30);
    expect(renderedItems.length).toBeGreaterThan(3);
    expect(screen.getByText("Recipient 0")).toBeInTheDocument();
  });

  it("formats byte sizes, transfer speeds, and ETAs consistently", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1024 * 1024)).toBe("1.0 MB");
    expect(formatSpeedBps(512 * 1024 * 1024)).toBe("512.0 MB/s");
    expect(formatSpeedBps(2 * 1024 * 1024 * 1024)).toBe("2.00 GB/s");
    expect(formatEtaMs(125_000)).toBe("2m 5s remaining");
  });

  it("validates AppSettings and InputPathSummary IPC schemas strictly", () => {
    const parsed = AppSettingsSchema.parse({
      theme: "dark",
      defaultOutputDir: null,
      chunkSizeMiB: 4,
      argonPreset: "standard",
      historyEnabled: true,
      historyIncludeNames: false,
      privacyModeDefault: false,
      autoLockMinutes: 15,
      minimizeToTrayOnClose: false,
      onboardingCompleted: true,
      sidebarCollapsed: false,
    });
    expect(parsed.chunkSizeMiB).toBe(4);

    const inputItem = InputPathSummarySchema.parse({
      path: "D:\\Docs\\secret.pdf",
      name: "secret.pdf",
      kind: "file",
      fileCount: 1,
      totalBytes: 4096,
    });
    expect(inputItem.fileCount).toBe(1);
  });
});
