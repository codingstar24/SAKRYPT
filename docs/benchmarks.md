# Performance & Benchmark Report — SAKRYPT

Reference target hardware: **AMD Ryzen 5 6600H (6C/12T, 7.19 GB usable RAM), Windows x64, NVMe SSD**.

> **Honesty Policy:** Only directly measured results on this hardware are recorded below. Unmeasured phases are explicitly marked *Pending Phase X*.

## Performance Budget Tracker (§5)

| # | Metric | Budget | Phase 0 (Measured) | Phase 1 (Crypto Core) | Phase 5 | Phase 8 (Final) |
| --- | --- | --- | --- | --- | --- | --- |
| P1 | NSIS Installer size | ≤ 25 MB (target ~15 MB) | **1.71 MiB** (`1,796,003 B`) | — | — | — |
| P2 | Cold start → interactive | ≤ 1.5 s (10-run median) | **107 ms** (window idle; first run 476 ms) | — | — | — |
| P3 | Idle RAM (dashboard open) | ≤ 120 MB (target 50–100 MB) | *Pending Phase 5* | — | — | — |
| P4 | Encryption RSS overhead (≥ 10 GB) | ≤ 96 MB above baseline | *Pending Phase 4* | — | — | — |
| P5 | XChaCha20-Poly1305 throughput | ≥ 500 MB/s NVMe / ≥ 250 MB/s SATA | — | **2.39 GiB/s** encrypt / **2.42 GiB/s** decrypt (in-memory Criterion 4 MiB) | — | — |
| P6 | Idle CPU | ~0% | *Pending Phase 5* | — | — | — |
| P7 | UI frame rate (10k row list) | 60 fps | *Pending Phase 5* | — | — | — |
| P8 | Input feedback latency | < 100 ms | *Pending Phase 5* | — | — | — |
| P9 | IPC progress event rate | ≤ 10 Hz | *Pending Phase 4* | — | — | — |
| P10 | Initial JS bundle (gzipped) | ≤ 250 KB | **90.43 KB** (`react-vendor` 53.84 KB + `index` 36.59 KB; `LatticeLabPage` 1.16 KB) | — | — | — |
| P11 | Background footprint | Single process + WebView2 | *Pending Phase 5* | — | — | — |
| P12 | Temp disk during decrypt | ≤ 1× payload, atomic rename | *Pending Phase 4* | — | — | — |

## Phase 1 Criterion & KDF Baselines (`sakrypt-core`, Release Build)

### XChaCha20-Poly1305 `secretstream` (`dryoc` AVX2 SIMD)
| Chunk Size | Encrypt Mean Time | Encrypt Throughput | Decrypt Mean Time | Decrypt Throughput |
| --- | --- | --- | --- | --- |
| 1 MiB | 415.02 µs | **2.3530 GiB/s** | 400.88 µs | **2.4361 GiB/s** |
| 4 MiB *(default)* | 1.6355 ms | **2.3884 GiB/s** | 1.6134 ms | **2.4212 GiB/s** |
| 8 MiB | 3.3240 ms | **2.3503 GiB/s** | 3.2717 ms | **2.3879 GiB/s** |

*(Phase 4 will measure sustained end-to-end NVMe file I/O throughput on a real 5 GB payload alongside these CPU cipher ceilings.)*

### Profile `PQ1` Public-Key Primitives (Criterion, 100 samples)
| Operation | Mean Latency |
| --- | --- |
| `ML-KEM-1024` KeyGen | **16.92 µs** |
| `ML-KEM-1024` Encapsulate | **5.87 µs** |
| `ML-KEM-1024` Decapsulate | **10.42 µs** |
| `ML-DSA-87` KeyGen | **238.27 µs** |
| `ML-DSA-87` Sign | **492.72 µs** |
| `ML-DSA-87` Verify | **80.26 µs** |

### Argon2id v0x13 Key Derivation (`sakrypt-cli argon-bench`, Release)
| Preset | Parameters | Measured Latency |
| --- | --- | --- |
| `Fast` | `m=64 MiB, t=2, p=1` | **68.6 ms** |
| `Standard` *(default)* | `m=256 MiB, t=4, p=2` | **640.6 ms** *(≥ 500 ms target met)* |
| `Paranoid` | `m=512 MiB, t=4, p=2` | **1,209.6 ms** |

## Phase 0 Measurement Details

- **Bundle breakdown (`vite build` 6.4.6):** `index.html` 0.41 KB gz, `index.css` 5.76 KB gz, `react-vendor.js` 53.84 KB gz, `index.js` 36.63 KB gz, `LatticeLabPage.js` (lazy) 1.16 KB gz.
- **Native executable & NSIS installer:** `sakrypt-desktop.exe` 5.14 MiB, `SAKRYPT_1.0.0_x64-setup.exe` 1.71 MiB.
- **Cold-start 10-run sequence:** `[476, 107, 107, 106, 109, 133, 106, 134, 104, 104] ms` → median **107 ms**.
