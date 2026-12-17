import { z } from "zod";

export const SakErrorCodeSchema = z.enum([
  "E_FORMAT_VERSION",
  "E_PROFILE_UNSUPPORTED",
  "E_AUTH_FAILED",
  "E_KEY_INELIGIBLE",
  "E_DISK_SPACE",
  "E_CANCELLED",
  "E_VAULT_LOCKED",
  "E_VAULT_CORRUPT",
  "E_INVALID_INPUT",
  "E_NOT_FOUND",
  "E_DUPLICATE",
  "E_CRYPTO",
  "E_STORAGE",
  "E_IO",
  "E_UPDATE_SIGNATURE",
  "E_UPDATE_DOWNGRADE",
  "E_INTERNAL",
]);

export type SakErrorCode = z.infer<typeof SakErrorCodeSchema>;

export const SakErrorSchema = z.object({
  code: SakErrorCodeSchema,
  message: z.string(),
  detail: z.string().nullable().optional(),
});

export type SakError = z.infer<typeof SakErrorSchema>;

export function parseSakError(err: unknown): SakError {
  if (typeof err === "object" && err !== null) {
    const parsed = SakErrorSchema.safeParse(err);
    if (parsed.success) {
      return parsed.data;
    }
    if ("message" in err && typeof err.message === "string") {
      try {
        const json = JSON.parse(err.message) as unknown;
        const inner = SakErrorSchema.safeParse(json);
        if (inner.success) {
          return inner.data;
        }
      } catch {
        return { code: "E_INTERNAL", message: err.message, detail: null };
      }
      return { code: "E_INTERNAL", message: err.message, detail: null };
    }
  }
  if (typeof err === "string") {
    try {
      const json = JSON.parse(err) as unknown;
      const inner = SakErrorSchema.safeParse(json);
      if (inner.success) {
        return inner.data;
      }
    } catch {
      return { code: "E_INTERNAL", message: err, detail: null };
    }
    return { code: "E_INTERNAL", message: err, detail: null };
  }
  return {
    code: "E_INTERNAL",
    message: "An unexpected internal error occurred.",
    detail: null,
  };
}
