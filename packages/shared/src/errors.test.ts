import { describe, expect, it } from "vitest";
import { parseSakError } from "./errors";

describe("parseSakError", () => {
  it("parses structured IPC SakError objects", () => {
    const err = parseSakError({
      code: "E_AUTH_FAILED",
      message: "Signature verification failed.",
      detail: null,
    });
    expect(err.code).toBe("E_AUTH_FAILED");
    expect(err.message).toBe("Signature verification failed.");
  });

  it("normalizes unknown values safely without leaking secrets", () => {
    const err = parseSakError(42);
    expect(err.code).toBe("E_INTERNAL");
  });
});
