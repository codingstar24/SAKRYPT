# System Architecture — SAKRYPT (Project 1179)

## 1. Two-Boundary Design

SAKRYPT enforces a strict separation between the cryptographic/storage core and the desktop presentation layer:

```
┌─────────────────────── apps/desktop (Tauri 2 · WebView2) ────────────────────────┐
│  React 18 + TypeScript UI — screens, state (Zustand), flows, validation        │
│  (ZERO cryptographic code in the webview — enforced by ESLint + CSP)           │
│        │  typed Tauri commands (invoke)            ▲  events (listen, ≤10 Hz) │
│  src-tauri (thin Rust layer) — commands, events, window/tray, DPAPI, timers    │
│        │                                                                       │
│  crates/sakrypt-core — ALL cryptography: identities, PQ KEM/DSA, secretstream, │
│  HKDF/AES-KW/Argon2id, .sak container, streaming engine, vault format, storage │
│        │                                                                       │
│  ml-kem · ml-dsa · secretstream · argon2 · hkdf · aes-kw · rusqlite (SQLite)   │
│  OS RNG · Windows DPAPI / Credential Manager · filesystem                      │
└────────────────────────────────────────────────────────────────────────────────┘
```

## 2. Responsibility Split

- **`crates/sakrypt-core`**:
  - Cryptographic profile `PQ1` (`ML-KEM-1024`, `ML-DSA-87`, `XChaCha20-Poly1305 secretstream`, `HKDF-SHA-256`, `AES-256-KW`, `Argon2id`, `SHA-256`/`SHA-3`).
  - `.sak` v1 container reader, writer, validator, canonical signing payload builder.
  - `.sakvault` encrypted single-file vault engine with crash-safe write journal.
  - Bounded-memory streaming file engine with cancellation tokens and cross-file parallelism.
  - Windows DPAPI private-key storage + Key Guardian `.sakkey` / recovery-kit generation.
  - SQLite metadata repository (`WAL` mode; never stores plaintext secrets).
- **`apps/desktop/src-tauri`**:
  - Command registration (`commands/*`), runtime job registry (`state.rs`), progress event throttling (`<= 10 Hz`), window controls, optional tray lock-all shortcut, inactivity auto-lock timer.
- **`packages/shared`**:
  - Single source of truth for TypeScript IPC DTOs and Zod runtime schemas mirroring Rust `serde` types.
- **`apps/desktop/src`**:
  - All 11 screens, onboarding wizard, command palette (`Ctrl+K`), keyboard shortcuts, QR export/import rendering & decoding, password entropy estimation, drag-drop routing, theme/motion system, offline docs viewer, and the code-split Lattice Lab route.

## 3. Asynchronous Job Model

Every long-running operation (`encrypt`, `decrypt`, `vault_add`, `vault_extract`, `vault_verify`, `lab_benchmark`) runs in a Rust async/blocking worker pool with:
1. Unique `jobId` returned immediately to the UI (`< 100 ms` input feedback).
2. `CancellationToken` checked at every chunk boundary.
3. Progress throttle gate in Rust emitting `sakrypt://job-progress` at most once every `100 ms` (`<= 10 Hz`) plus terminal completion/cancellation/error event.
4. Atomic `.tmp` staging files swept on cancellation and on application startup.

## 4. Language Boundary & Measured Footprint (§4.1)

Measured directly across production source directories (excluding `tests/` integration crates & Vitest `.test.*` specs):
- **TypeScript / React / CSS / Lattice Lab (`apps/desktop/src`, `packages/shared/src`, `research/lattice-lab`):** `11,488` lines (`54.6%`). Zero cryptographic imports (`eslint` enforces `no-restricted-globals`/`no-restricted-properties` banning `crypto` and `fetch`).
- **Rust (`crates/sakrypt-core/src`, `apps/desktop/src-tauri/src`):** `9,543` formatted lines (`45.4%`), including `#[cfg(test)]` modules, Rustdoc comments, binary container parsers (`.sak`, `.sakvault`, `.sakkey`, `.saksig`, `.sakpub`, `.sakupdate`), Windows DPAPI bindings, SQLite schema/queries, and the `sakrypt-cli` verification/benchmark binary (`main.rs`). While higher than an idealized ~25% estimate due to implementing multiple custom binary codecs + fuzz-hardened parsers + Rustdoc + CLI tools natively rather than relying on external container crates, the strict zero-JS-crypto security boundary is 100% maintained.
