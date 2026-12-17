import QRCode from "qrcode";
import jsQR from "jsqr";

const QR_PART_PREFIX = "SAKQR1:";
const TARGET_PART_LEN = 1850;

export function splitQrPayload(payload: string): string[] {
  const trimmed = payload.trim();
  if (trimmed.length <= TARGET_PART_LEN) {
    return [`${QR_PART_PREFIX}1/1:${trimmed}`];
  }
  const total = Math.ceil(trimmed.length / TARGET_PART_LEN);
  const parts: string[] = [];
  for (let idx = 0; idx < total; idx += 1) {
    const start = idx * TARGET_PART_LEN;
    const chunk = trimmed.slice(start, start + TARGET_PART_LEN);
    parts.push(`${QR_PART_PREFIX}${String(idx + 1)}/${String(total)}:${chunk}`);
  }
  return parts;
}

export function reassembleQrParts(scannedStrings: string[]): string {
  const unique = Array.from(new Set(scannedStrings.map((s) => s.trim()).filter(Boolean)));
  if (unique.length === 0) {
    throw new Error("No readable QR code was detected in this image.");
  }

  // Direct single-QR uncompressed or SAKPUBZ1 payload
  const direct = unique.find((s) => !s.startsWith(QR_PART_PREFIX));
  if (direct && (direct.startsWith("SAKPUBZ1:") || direct.startsWith("{"))) {
    return direct;
  }

  const parsed = new Map<number, { total: number; data: string }>();
  let expectedTotal: number | null = null;

  for (const item of unique) {
    if (!item.startsWith(QR_PART_PREFIX)) continue;
    const rest = item.slice(QR_PART_PREFIX.length);
    const colonIdx = rest.indexOf(":");
    if (colonIdx <= 0) continue;
    const header = rest.slice(0, colonIdx);
    const data = rest.slice(colonIdx + 1);
    const slashParts = header.split("/");
    if (slashParts.length !== 2) continue;
    const idx = Number.parseInt(slashParts[0] ?? "", 10);
    const total = Number.parseInt(slashParts[1] ?? "", 10);
    if (!Number.isFinite(idx) || !Number.isFinite(total) || idx < 1 || idx > total) continue;
    if (expectedTotal !== null && expectedTotal !== total) {
      throw new Error("QR image contains mismatched identity fragments.");
    }
    expectedTotal = total;
    parsed.set(idx, { total, data });
  }

  if (expectedTotal === null) {
    throw new Error("QR code does not contain a valid SAKRYPT public identity.");
  }

  const missing: number[] = [];
  const joined: string[] = [];
  for (let i = 1; i <= expectedTotal; i += 1) {
    const entry = parsed.get(i);
    if (!entry) {
      missing.push(i);
    } else {
      joined.push(entry.data);
    }
  }

  if (missing.length > 0) {
    throw new Error(
      `Found ${String(parsed.size)} of ${String(expectedTotal)} QR parts (missing part ${missing.join(", ")}).`,
    );
  }

  return joined.join("");
}

export async function renderQrPartDataUrl(partText: string, sizePx = 360): Promise<string> {
  return QRCode.toDataURL(partText, {
    width: sizePx,
    margin: 2,
    errorCorrectionLevel: "M",
    color: {
      dark: "#0B0E13",
      light: "#FFFFFF",
    },
  });
}

function loadImageElement(src: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("Failed to render QR tile image."));
    img.src = src;
  });
}

export async function renderQrSheetPngDataUrl(
  identityName: string,
  shortFingerprint: string,
  qrPayload: string,
): Promise<{ parts: string[]; partDataUrls: string[]; sheetDataUrl: string }> {
  const parts = splitQrPayload(qrPayload);
  const tileSize = 360;
  const partDataUrls = await Promise.all(parts.map((p) => renderQrPartDataUrl(p, tileSize)));

  const gap = 36;
  const padX = 40;
  const headerH = 74;
  const footerH = 38;
  const canvasW = padX * 2 + parts.length * tileSize + Math.max(0, parts.length - 1) * gap;
  const canvasH = headerH + tileSize + footerH + 24;

  const canvas = document.createElement("canvas");
  canvas.width = canvasW;
  canvas.height = canvasH;
  const ctx = canvas.getContext("2d");
  if (!ctx) {
    throw new Error("Canvas 2D context unavailable.");
  }

  ctx.fillStyle = "#FFFFFF";
  ctx.fillRect(0, 0, canvasW, canvasH);

  ctx.fillStyle = "#0B0E13";
  ctx.font = "600 20px Inter, system-ui, sans-serif";
  ctx.fillText(`SAKRYPT PQ1 Public Identity — ${identityName}`, padX, 34);
  ctx.fillStyle = "#475569";
  ctx.font = "500 14px monospace";
  ctx.fillText(`Fingerprint prefix: ${shortFingerprint}  (${String(parts.length)} QR frames)`, padX, 58);

  for (let i = 0; i < partDataUrls.length; i += 1) {
    const url = partDataUrls[i];
    if (!url) continue;
    const img = await loadImageElement(url);
    const x = padX + i * (tileSize + gap);
    const y = headerH;
    ctx.drawImage(img, x, y, tileSize, tileSize);
    ctx.fillStyle = "#334155";
    ctx.font = "600 13px monospace";
    ctx.fillText(`Part ${String(i + 1)} / ${String(parts.length)}`, x + 132, y + tileSize + 22);
  }

  return {
    parts,
    partDataUrls,
    sheetDataUrl: canvas.toDataURL("image/png"),
  };
}

function scanSubImage(
  sourceCanvas: HTMLCanvasElement,
  sx: number,
  sy: number,
  sw: number,
  sh: number,
): string | null {
  const c = document.createElement("canvas");
  c.width = sw;
  c.height = sh;
  const ctx = c.getContext("2d", { willReadFrequently: true });
  if (!ctx) return null;
  ctx.drawImage(sourceCanvas, sx, sy, sw, sh, 0, 0, sw, sh);
  const imgData = ctx.getImageData(0, 0, sw, sh);
  const found = jsQR(imgData.data, sw, sh, { inversionAttempts: "dontInvert" });
  return found?.data ?? null;
}

export async function decodeQrFromImageFile(file: File): Promise<string> {
  const url = URL.createObjectURL(file);
  try {
    const img = await loadImageElement(url);
    const w = img.naturalWidth || img.width;
    const h = img.naturalHeight || img.height;
    if (w < 32 || h < 32) {
      throw new Error("Image is too small to contain a QR code.");
    }
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) {
      throw new Error("Canvas 2D context unavailable.");
    }
    ctx.drawImage(img, 0, 0, w, h);

    const results: string[] = [];

    // 1. Scan full image first (handles single QR uploads)
    const full = scanSubImage(canvas, 0, 0, w, h);
    if (full) {
      results.push(full);
    }

    // 2. Scan horizontal thirds & halves & quadrants (handles multi-part QR identity sheets)
    for (const divisions of [3, 2, 4]) {
      const sliceW = Math.floor(w / divisions);
      for (let i = 0; i < divisions; i += 1) {
        const sx = Math.max(0, i * sliceW - 12);
        const sw = Math.min(w - sx, sliceW + 24);
        const hit = scanSubImage(canvas, sx, 0, sw, h);
        if (hit) results.push(hit);
      }
    }

    return reassembleQrParts(results);
  } finally {
    URL.revokeObjectURL(url);
  }
}
