# Performance & Benchmark Report — SAKRYPT

Reference target hardware: **AMD Ryzen 5 6600H (6C/12T, 7.19 GB usable RAM), Windows x64, NVMe SSD**.

> **Honesty Policy:** Only directly measured results on this hardware are recorded below. Unmeasured phases are explicitly marked *Pending Phase X*.

## Performance Budget Tracker (§5)

| # | Metric | Budget | Phase 0 (Measured) | Phase 5 | Phase 7 | Phase 8 (Final) |
| --- | --- | --- | --- | --- | --- | --- |
| P1 | NSIS Installer size | ≤ 25 MB (target ~15 MB) | **1.71 MiB** (`1,796,003 B`) | — | — | — |
| P2 | Cold start → interactive | ≤ 1.5 s (10-run median) | **107 ms** (window idle; first run 476 ms) | — | — | — |
| P3 | Idle RAM (dashboard open) | ≤ 120 MB (target 50–100 MB) | *Pending Phase 5* | — | — | — |
| P4 | Encryption RSS overhead (≥ 10 GB) | ≤ 96 MB above baseline | *Pending Phase 4* | — | — | — |
| P5 | XChaCha20-Poly1305 throughput | ≥ 500 MB/s NVMe / ≥ 250 MB/s SATA | *Pending Phase 1/4* | — | — | — |
| P6 | Idle CPU | ~0% | *Pending Phase 5* | — | — | — |
| P7 | UI frame rate (10k row list) | 60 fps | *Pending Phase 5* | — | — | — |
| P8 | Input feedback latency | < 100 ms | *Pending Phase 5* | — | — | — |
| P9 | IPC progress event rate | ≤ 10 Hz | *Pending Phase 4* | — | — | — |
| P10 | Initial JS bundle (gzipped) | ≤ 250 KB | **90.43 KB** (`react-vendor` 53.84 KB + `index` 36.59 KB; `LatticeLabPage` split 1.16 KB) | — | — | — |
| P11 | Background footprint | Single process + WebView2 | *Pending Phase 5* | — | — | — |
| P12 | Temp disk during decrypt | ≤ 1× payload, atomic rename | *Pending Phase 4* | — | — | — |

## Phase 0 Measurement Details

- **Bundle breakdown (`vite build` 6.4.6):**
  - `dist/index.html`: 0.86 kB (0.41 kB gzip)
  - `dist/assets/index.css`: 27.12 kB (5.76 kB gzip)
  - `dist/assets/react-vendor.js`: 164.41 kB (53.84 kB gzip)
  - `dist/assets/index.js`: 130.65 kB (36.63 kB gzip)
  - `dist/assets/LatticeLabPage.js` (lazy route): 1.92 kB (1.16 kB gzip)
- **Native executable & NSIS installer:**
  - `sakrypt-desktop.exe`: 5.14 MiB (`5,389,312 bytes`)
  - `SAKRYPT_1.0.0_x64-setup.exe`: 1.71 MiB (`1,796,003 bytes`)
- **Cold-start 10-run sequence (`sakrypt-desktop.exe` window idle):**
  - `[476, 107, 107, 106, 109, 133, 106, 134, 104, 104] ms` → median **107 ms** (min 104 ms, max 476 ms). Note: Phase 5/8 will add WebView2 DOM ready-to-interact E2E timing.
