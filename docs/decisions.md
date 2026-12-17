# Architecture Decision Records (ADRs)

Every architectural judgment call or clarification beyond `PROMPT.md` is logged here using the format: Context → Options → Decision → Consequences.

---

## ADR-001: Software License Selection
- **Date:** 2026-12-17
- **Context:** Section 26 specifies MIT unless the owner specifies otherwise, and Section 4.3 requires compatible binary-distributable dependency licenses.
- **Options:**
  1. MIT License (permissive, compatible with Tauri, React, RustCrypto, MIT/Apache-2.0 crates).
  2. Apache-2.0 License.
- **Decision:** Adopt the **MIT License** (`LICENSE`) across the workspace.
- **Consequences:** Simple, permissive redistribution for both NSIS installer and portable `.zip` bundles; all chosen dependencies (MIT / Apache-2.0 / BSD / ISC / Zlib) remain fully compatible.

## ADR-002: Pinning Tauri 2.x, React 18, and Vite 6
- **Date:** 2026-12-17
- **Context:** Package registries currently offer pre-release or newer major versions (`tauri` 3.0.0-alpha.7, `react` 19.x), whereas Section 4.2 mandates **Tauri 2.x** and **React 18 + TypeScript 5 + Vite**.
- **Options:**
  1. Float latest tags (`3.0.0-alpha`, React 19).
  2. Pin stable **Tauri 2.13.x**, **React 18.3.x**, **React Router 6.30.x**, **TypeScript 5.9.x**, **Vite 6.4.x**.
- **Decision:** Pin Tauri 2.13.x (`2.13.1`), React 18.3.x (`18.3.1`), React Router DOM 6 (`6.30.x`), TypeScript 5.9.x, and Vite 6.4.x.
- **Consequences:** Strictly satisfies Section 4.2, avoids unstable alpha desktop runtime changes, and guarantees zero peer-dependency conflicts.

## ADR-003: Pre-Paint Theme Initialization with Strict CSP
- **Date:** 2026-12-17
- **Context:** Section 16.3 (#22) requires applying persisted theme pre-paint to avoid a startup flash, while Section 6 requires a strict CSP with no `'unsafe-inline'` scripts and no `eval`.
- **Options:**
  1. Inline `<script>` in `index.html` with `'unsafe-inline'` or SHA-256 CSP hash maintenance.
  2. Synchronous local `<script src="/theme-init.js"></script>` inside `<head>` before stylesheets.
- **Decision:** Load a tiny synchronous local `/theme-init.js` from `'self'` in `<head>`.
- **Consequences:** Executes synchronously before first paint (zero flash when switching Dark/Light/Auto) while preserving strict `script-src 'self'`.

## ADR-004: Lattice Lab Benchmark Isolation Within the Rust Boundary
- **Date:** 2026-12-17
- **Context:** Section 4.1 permits Rust only in `crates/sakrypt-core` and `apps/desktop/src-tauri`, and bans all crypto in the webview. Section 10 (M10) requires real local ML-KEM-512/768/1024 and ML-DSA-44/65/87 benchmarks on the user's CPU with zero code shared with production engine key paths.
- **Options:**
  1. Separate third Rust crate for Lattice Lab (violates Section 4.1 two-component Rust rule).
  2. Isolated `crates/sakrypt-core/src/lab_bench.rs` module that performs ephemeral in-memory benchmark calls directly against `ml_kem` / `ml_dsa` primitives with zero imports from `identity`, `dpapi`, `container`, `vault`, or `db`, while keeping all visualizations, LWE/Module-LWE math, toy attack sims, and parameter analysis in TypeScript (`research/lattice-lab/` + lazy-loaded UI route).
- **Decision:** Option 2.
- **Consequences:** Honors the strict two-crate Rust boundary, keeps zero crypto in JS, and guarantees production key paths remain completely untouched by Lab experiments.

## ADR-005: Pure-Rust `crypto_secretstream` Selection (`dryoc 2.1.1`)
- **Date:** 2026-12-17
- **Context:** Section 4.2 permits `libsodium-sys` or a maintained pure-Rust libsodium-compatible crate passing libsodium's test vectors, subject to the P5 budget (>= 500 MB/s on Ryzen 5 6600H + NVMe).
- **Options:**
  1. `libsodium-sys-stable` (requires MSYS2/autotools native C build on Windows).
  2. `crypto_secretstream 0.2.0` (older RustCrypto `aead 0.5` ecosystem, scalar Rust).
  3. `dryoc 2.1.1` (pure Rust with runtime-detected AVX2/AVX-512 ChaCha20 + Poly1305 kernels and exact libsodium `secretstream` byte format).
- **Decision:** Adopt **`dryoc 2.1.1`** for production `crypto_secretstream_xchacha20poly1305`, while using `crypto_secretstream 0.2.0` solely in `[dev-dependencies]` for cross-implementation KAT verification.
- **Consequences:** Passes bidirectional cross-crate libsodium `secretstream` interoperability tests, eliminates native C cross-compile fragility, and measures **~2.39 GiB/s** at 4 MiB chunks on Ryzen 5 6600H (exceeding P5 by >4.7×).

## ADR-006: Tuning `ArgonPreset::Standard` Iterations to `t=4`
- **Date:** 2026-12-17
- **Context:** Section 8.4 cites `m=256 MiB, t=3, p=2` as defaults while simultaneously requiring that `Standard` take **>= 0.5 s** on mid-range hardware. Measured on Ryzen 5 6600H in release mode, `t=3` completed in `471.8 ms` (slightly under 500 ms).
- **Decision:** Set `ArgonPreset::Standard` to `m=256 MiB, t=4, p=2` (and store explicit `(m, t, p)` parameters inside every container/vault header so future tuning never breaks decryption of older files).
- **Consequences:** Reliably exceeds 0.5 s on modern Ryzen 5 hardware while keeping forward/backward compatibility via header-stored Argon2id parameters.

## ADR-007: Compact Binary `.sak` Envelope vs ASN.1 CMS Encoding
- **Date:** 2026-12-17
- **Context:** Section 8.1 specifies following the KEM + HKDF + AES-KW recipient conventions of RFC 9936 while Section 9 specifies the `.sak` v1 binary section table format.
- **Decision:** Implement the exact RFC 9936 cryptographic key-encapsulation pipeline (`ML-KEM-1024 -> HKDF-SHA-256 -> AES-256-KW`) inside SAKRYPT's bounded `.sak` v1 binary container rather than ASN.1 DER `EnvelopedData`.
- **Consequences:** Simpler, fuzz-hardened bounded length parsing without ASN.1 BER/DER parser attack surface, while maintaining RFC 9936 cryptographic security semantics.

## ADR-008: Multi-Part ISO-18004 QR Sheet for 4.18 KB `.sakpub` Bundles
- **Date:** 2026-12-17
- **Context:** A `PQ1` SAK ID public bundle contains a 1,568-byte `ML-KEM-1024` encapsulation key and a 2,592-byte `ML-DSA-87` verifying key (4,160+ incompressible bytes). Standard ISO/IEC 18004 QR Version 40-L holds at most 2,953 binary bytes.
- **Options:**
  1. Shrink/hash public keys in QR (impossible without an online key lookup server, violating Section 6 offline operation).
  2. Partition the deflated `SAKPUBZ1:` payload into 3 crisp, medium-density ISO-18004 QR parts (`SAKQR1:1/3:...`, `2/3:...`, `3/3:...`) rendered onto a single downloadable PNG card (plus frame-by-frame display in the UI) and reassembled automatically by `jsQR` quadrant scanning on import.
- **Decision:** Option 2.
- **Consequences:** Full lossless offline QR export/import round-trip for complete `PQ1` public keys with zero server dependency and high scan reliability.
