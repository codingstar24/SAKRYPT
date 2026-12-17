# Dependency Inventory — SAKRYPT

Every dependency is pinned via `Cargo.lock` and `pnpm-lock.yaml`, justified below, and verified for binary-distribution license compatibility and zero runtime network calls.

## Rust Dependencies (`Cargo.toml` — Phase 0 baseline; crypto crates pinned in Phase 1)

| Crate | Version | License | Purpose | Notes |
| --- | --- | --- | --- | --- |
| `tauri` | `2.13.x` | MIT / Apache-2.0 | Desktop shell (WebView2 on Windows) | Official Tauri 2 stable |
| `tauri-build` | `2.x` | MIT / Apache-2.0 | Build-time resource embedding | Build dependency only |
| `tauri-plugin-dialog` | `2.9.x` | MIT / Apache-2.0 | Native file/folder open & save dialogs | Thin OS dialog wrapper |
| `tauri-plugin-fs` | `2.8.x` | MIT / Apache-2.0 | Scoped filesystem capabilities (if needed) | Scoped to explicit user actions |
| `tauri-plugin-clipboard-manager` | `2.5.x` | MIT / Apache-2.0 | Offline clipboard import/export for `.sakpub` bundles | User-triggered only |
| `serde` / `serde_json` | `1.x` | MIT / Apache-2.0 | Typed IPC serialization | Zero-network local JSON |
| `thiserror` | `2.x` | MIT / Apache-2.0 | Typed `SakError` error definitions | User-safe error mapping |
| `tokio` | `1.x` | MIT | Async task execution & cancellation tokens | `rt-multi-thread`, `sync`, `time` only (no `net`) |

*(Phase 1–6 crypto & storage crates—`ml-kem`, `ml-dsa`, `crypto_secretstream`/`libsodium-sys-stable`, `argon2`, `hkdf`, `sha2`, `sha3`, `aes-kw`, `zeroize`, `rand`, `rayon`, `rusqlite`, `windows`—will be pinned and documented here alongside KAT verification in Phase 1.)*

## Frontend & Tooling Dependencies (`package.json`)

| Package | Version | License | Purpose | Notes |
| --- | --- | --- | --- | --- |
| `react` / `react-dom` | `18.3.1` | MIT | UI component runtime | Per Section 4.2 |
| `react-router-dom` | `6.30.x` | MIT | Client-side navigation across 11 sections | Per Section 4.2 |
| `zustand` | `5.1.0` | MIT | Lightweight deterministic UI state | Per Section 4.2 |
| `lucide-react` | `1.94.0` | ISC | Tree-shaken SVG icon library | Zero icon fonts |
| `zod` | `4.6.x` (or `3.x`) | MIT | Runtime validation at IPC boundary | Shared contract validation |
| `@fontsource-variable/inter` | `5.3.2` | OFL-1.1 | Self-hosted Inter Variable UI font (latin subset) | Zero network font fetches |
| `@fontsource/jetbrains-mono` | `5.3.1` | OFL-1.1 | Self-hosted monospace font for fingerprints/hex | Zero network font fetches |
| `@tauri-apps/api` | `2.13.0` | MIT / Apache-2.0 | Tauri 2 IPC invoke & event listeners | Local IPC only |
| `vite` | `6.4.x` | MIT | Bundler with manual route code-splitting | Dev/build tool only |
| `typescript` | `5.9.x` | Apache-2.0 | Strict TypeScript compiler | Dev/build tool only |
| `vitest` / `@testing-library/react` | `5.1.x` / `16.3.x` | MIT | Unit & component testing | Test only |
| `eslint` / `typescript-eslint` | `10.x` / `8.x` | MIT | Strict static lint (`no-any`, no webcrypto/fetch) | Dev only |

## License Compatibility Summary

All production dependencies use permissive licenses (**MIT**, **Apache-2.0**, **ISC**, **OFL-1.1**) compatible with Windows binary distribution under SAKRYPT's MIT license. No GPL/AGPL runtime dependencies exist.
