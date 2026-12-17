import { describe, expect, it } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { App } from "@/App";
import { formatFingerprintGroups } from "@/components";

describe("SAKRYPT Phase 0 shell", () => {
  it("renders all 11 navigation sections in sidebar", async () => {
    render(<App />);
    await waitFor(() => expect(screen.getByText(/PQ1 · v1\.0\.0/)).toBeInTheDocument());
    const labels = [
      "Overview",
      "SAK ID",
      "Encrypt",
      "Decrypt",
      "Vaults",
      "Recipients",
      "Key Guardian",
      "Signatures",
      "Security Audit",
      "Lattice Lab",
      "Settings",
    ];
    for (const label of labels) {
      expect(screen.getByRole("link", { name: label })).toBeInTheDocument();
    }
  });

  it("switches theme between dark and light in Settings", async () => {
    render(<App />);
    await waitFor(() => expect(screen.getByText(/PQ1 · v1\.0\.0/)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("link", { name: "Settings" }));
    const lightRadio = screen.getByRole("radio", { name: "Light" });
    fireEvent.click(lightRadio);
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");

    const darkRadio = screen.getByRole("radio", { name: "Dark" });
    fireEvent.click(darkRadio);
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
  });

  it("opens command palette with Ctrl+K and closes on Escape", async () => {
    render(<App />);
    await waitFor(() => expect(screen.getByText(/PQ1 · v1\.0\.0/)).toBeInTheDocument());
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(screen.getByRole("dialog", { name: "Command Palette" })).toBeInTheDocument();

    fireEvent.keyDown(screen.getByRole("dialog", { name: "Command Palette" }), {
      key: "Escape",
    });
    expect(screen.queryByRole("dialog", { name: "Command Palette" })).not.toBeInTheDocument();
  });

  it("formats 64-char fingerprints into 8 groups of 8", () => {
    const sample = "a".repeat(64);
    const groups = formatFingerprintGroups(sample);
    expect(groups).toHaveLength(8);
    expect(groups[0]).toBe("AAAAAAAA");
  });
});
