import { describe, expect, it } from "vitest";
import { evaluatePasswordStrength } from "@/services/passwordStrength";
import { reassembleQrParts, splitQrPayload } from "@/services/qrCodec";

describe("qrCodec", () => {
  it("splits and reassembles large SAKPUBZ1 payloads across multiple QR parts", () => {
    const sample = "SAKPUBZ1:" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/".repeat(150);
    const parts = splitQrPayload(sample);
    expect(parts.length).toBe(4);
    const reordered = [parts[2] ?? "", parts[0] ?? "", parts[3] ?? "", parts[1] ?? ""];
    expect(reassembleQrParts(reordered)).toBe(sample);
  });

  it("reports missing fragments clearly", () => {
    const sample = "SAKPUBZ1:" + "A".repeat(4200);
    const parts = splitQrPayload(sample);
    expect(() => reassembleQrParts([parts[0] ?? "", parts[2] ?? ""])).toThrow(/missing part 2/i);
  });
});

describe("passwordStrength", () => {
  it("scores weak vs very strong passphrases accurately", () => {
    expect(evaluatePasswordStrength("1234").score).toBeLessThanOrEqual(1);
    expect(evaluatePasswordStrength("correct-horse-99-Quantum!Battery").score).toBeGreaterThanOrEqual(3);
  });
});
