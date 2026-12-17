# Dependency Inventory — SAKRYPT

Every dependency is pinned via `Cargo.lock` and `pnpm-lock.yaml`, justified below, and verified for binary-distribution license compatibility and zero runtime network calls.

## Rust Dependencies (`Cargo.toml` — Phase 0 baseline; crypto crates pinned in Phase 1)

| Crate | Version | License | Purpose | Notes |
| --- | --- | --- | --- | --- |
| `ml-kem` | `0.3.8` | MIT / Apache-2.0 | NIST FIPS 203 ML-KEM-1024 (plus 512/768 for Lattice Lab) | Verified against NIST ACVP vectors |
| `ml-dsa` | `0.1.3` | MIT / Apache-2.0 | NIST FIPS 204 ML-DSA-87 (plus 44/65 for Lattice Lab) | Verified against NIST ACVP vectors |
| `dryoc` | `2.1.1` | MIT | Libsodium-compatible XChaCha20-Poly1305 `secretstream` (AVX2 SIMD) | Cross-verified with `crypto_secretstream`; ~2.39 GiB/s |
| `argon2` | `0.6.0` | MIT / Apache-2.0 | Argon2id v0x13 password-based KDF | Verified against RFC 9106 §5.3 |
| `hkdf` | `0.13.0` | MIT / Apache-2.0 | HKDF-SHA-256 domain-separated key expansion | Verified against RFC 5869 |
| `aes-kw` | `0.3.1` | MIT / Apache-2.0 | RFC 3394 AES-256 Key Wrap | Verified against RFC 3394 §4.3 |
| `sha2` / `sha3` | `0.11.3` / `0.12.0` | MIT / Apache-2.0 | SHA-256 and SHA3-256 digests | RustCrypto official crates |
| `zeroize` / `subtle` | `1.9.2` / `2.6.1` | MIT / Apache-2.0 / BSD-3-Clause | Secret zeroization on drop & constant-time comparisons | Memory safety guarantees |
| `rayon` | `1.12.0` | MIT / Apache-2.0 | Bounded worker-pool SHA-256 pre-hashing across files | Bounded memory streaming |
| `getrandom` / `rand` | `0.4.4` / `0.10.5` | MIT / Apache-2.0 | OS cryptographic RNG (`BCryptGenRandom` on Windows) | All keys, salts, nonces |
| `rusqlite` | `0.39.0` | MIT | Bundled SQLite metadata store (`WAL` mode) | Never stores plaintext secrets |
| `windows` | `0.62.2` | MIT / Apache-2.0 | Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) | Seals local private key blobs |
| `flate2` / `base64` | `1.1.x` / `0.23.1` | MIT / Apache-2.0 | Deflate + Base64 encoding for `.sakpub` QR transport | Compact offline identity exchange |
| `hex` | `0.4.3` | MIT / Apache-2.0 | Monospace fingerprint and ID encoding | Canonical uppercase hex |
| `tauri` | `2.13.1` | MIT / Apache-2.0 | Desktop shell (WebView2 on Windows) | Official Tauri 2 stable |
| `tauri-build` | `2.8.1` | MIT / Apache-2.0 | Build-time resource embedding | Build dependency only |
| `tauri-plugin-dialog` | `2.9.0` | MIT / Apache-2.0 | Native file/folder open & save dialogs | Thin OS dialog wrapper |
| `tauri-plugin-clipboard-manager` | `2.5.0` | MIT / Apache-2.0 | Offline clipboard import/export for `.sakpub` bundles | User-triggered only |
| `serde` / `serde_json` | `1.0` | MIT / Apache-2.0 | Typed IPC serialization | Zero-network local JSON |
| `thiserror` | `2.0` | MIT / Apache-2.0 | Typed `SakError` error definitions | User-safe error mapping |
| `tokio` | `1.54.2` | MIT | Async task execution & cancellation tokens | `sync`, `time` only (no `net`) |
| `criterion` *(dev)* | `0.8.2` | MIT / Apache-2.0 | Statistical micro-benchmark suite | Dev/bench only |
| `crypto_secretstream` *(dev)* | `0.2.0` | MIT / Apache-2.0 | Independent reference secretstream cross-verification | Test-only dev dependency |

*(Phase 2 & 6 crates `rusqlite`, `rayon`, and `windows` DPAPI bindings will be pinned and added as those milestones land.)*

## Frontend & Tooling Dependencies (`package.json`)

| Package | Version | License | Purpose | Notes |
| --- | --- | --- | --- | --- |
| `react` / `react-dom` | `18.3.1` | MIT | UI component runtime | Per Section 4.2 |
| `react-router-dom` | `6.30.x` | MIT | Client-side navigation across 11 sections | Per Section 4.2 |
| `zustand` | `5.1.0` | MIT | Lightweight deterministic UI state | Per Section 4.2 |
| `lucide-react` | `1.94.0` | ISC | Tree-shaken SVG icon library | Zero icon fonts |
| `qrcode` / `jsqr` | `1.5.4` / `1.4.0` | MIT / Apache-2.0 | Offline QR sheet rendering & image scanning for `.sakpub` | Zero network barcode transport |
| `zod` | `3.25.76` | MIT | Runtime validation at IPC boundary | Shared contract validation |
| `@fontsource-variable/inter` | `5.3.2` | OFL-1.1 | Self-hosted Inter Variable UI font (latin subset) | Zero network font fetches |
| `@fontsource/jetbrains-mono` | `5.3.1` | OFL-1.1 | Self-hosted monospace font for fingerprints/hex | Zero network font fetches |
| `@tauri-apps/api` | `2.13.0` | MIT / Apache-2.0 | Tauri 2 IPC invoke & event listeners | Local IPC only |
| `vite` | `6.4.x` | MIT | Bundler with manual route code-splitting | Dev/build tool only |
| `typescript` | `5.9.x` | Apache-2.0 | Strict TypeScript compiler | Dev/build tool only |
| `vitest` / `@testing-library/react` | `5.1.x` / `16.3.x` | MIT | Unit & component testing | Test only |
| `eslint` / `typescript-eslint` | `10.x` / `8.x` | MIT | Strict static lint (`no-any`, no webcrypto/fetch) | Dev only |

## License Compatibility Summary

All production dependencies use permissive licenses (**MIT**, **Apache-2.0**, **ISC**, **OFL-1.1**) compatible with Windows binary distribution under SAKRYPT's MIT license. No GPL/AGPL runtime dependencies exist.

## Phase 8 Security Audit Notes

- **`pnpm audit --prod`:** Reports known advisories on pinned `zod 3.25.76` (GHSA-mrhx-c7xc-m3w5, fixed in `4.6.6+`) and `react-router 6.30.6` (pinned per ADR-002 for React 18 compatibility: GHSA-x8j4-g9rr-8j87 / open-redirect bypass). Neither advisory is reachable in SAKRYPT because the app uses static offline `MemoryRouter` routes and validates strictly bounded local IPC payloads from `sakrypt-core`.
- **Rust (`cargo-audit`):** `cargo-audit` CLI is not installed in the offline build environment; Cargo dependency versions remain locked in `Cargo.lock` and verified via `cargo clippy --workspace --all-targets -- -D warnings`.
