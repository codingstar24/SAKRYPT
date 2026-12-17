const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB"] as const;

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  let value = bytes;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < BYTE_UNITS.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  const unit = BYTE_UNITS[unitIdx] ?? "B";
  if (unitIdx === 0) return `${String(Math.round(value))} B`;
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${unit}`;
}

export function formatSpeedBps(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return "0 MB/s";
  const mbps = bps / (1024 * 1024);
  if (mbps >= 1024) {
    return `${(mbps / 1024).toFixed(2)} GB/s`;
  }
  if (mbps >= 1) {
    return `${mbps.toFixed(1)} MB/s`;
  }
  return `${(bps / 1024).toFixed(0)} KB/s`;
}

export function formatEtaMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "—";
  const totalSec = Math.ceil(ms / 1000);
  if (totalSec < 60) return `${String(totalSec)}s remaining`;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return `${String(mins)}m ${String(secs)}s remaining`;
}

export function formatUtcShort(iso: string): string {
  if (!iso) return "—";
  return iso.replace("T", " ").replace("Z", " UTC");
}

export function baseName(filePath: string): string {
  const parts = filePath.replace(/\\/g, "/").split("/");
  return parts[parts.length - 1] ?? filePath;
}
