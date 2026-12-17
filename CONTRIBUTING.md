# Contributing to SAKRYPT

Thank you for helping improve SAKRYPT (Project 1179).

## Architectural Boundaries

1. **The Rust Boundary:** Rust is strictly limited to `crates/sakrypt-core` (cryptographic engine, `.sak` / `.sakvault` formats, streaming I/O, DPAPI key storage, SQLite metadata) and `apps/desktop/src-tauri` (thin Tauri 2 IPC/window/tray wrapper). All UI, routing, state, validation, visualizations, and Lattice Lab demos live in TypeScript/React/CSS.
2. **Zero Webview Cryptography:** Never import JS crypto libraries or use `window.crypto` / `crypto.subtle` in TypeScript.
3. **Zero Network Calls:** SAKRYPT is 100% offline-only. Never add network requests, telemetry, update-check HTTP calls, or external asset URLs.
4. **No `unwrap` / `expect` / `any`:** Rust production code must handle all errors via `Result` and pass `cargo clippy --workspace --all-targets -- -D warnings`. TypeScript must compile under `strict: true` and pass ESLint with zero `any`.

## Development Workflow

```powershell
pnpm install
pnpm lint
pnpm test
pnpm build
```

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `test:`, `docs:`, `perf:`, `refactor:`, `chore:`.

Any architectural tradeoff or deviation from `PROMPT.md` must be documented as an ADR in `docs/decisions.md`.
