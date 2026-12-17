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

## ADR-005: Pure-Rust `crypto_secretstream` Compatibility & Throughput Evaluation
- **Date:** 2026-12-17
- **Context:** Section 4.2 permits `libsodium-sys` or a maintained pure-Rust libsodium-compatible crate passing libsodium's test vectors, subject to the P5 budget (>= 500 MB/s on Ryzen 5 6600H + NVMe).
- **Decision:** Evaluate `crypto_secretstream` (RustCrypto pure Rust) vs `libsodium-sys-stable` with CMake/MSVC in Phase 1 using `criterion` and real 5 GB streaming benchmarks; record the selected crate and exact throughput numbers in `docs/benchmarks.md` and `docs/dependencies.md`.
- **Consequences:** Empirical verification guarantees both vector-exact libsodium compatibility and P5 compliance on target hardware.
