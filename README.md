# SAKRYPT (Project 1179) — Post-Quantum Offline Desktop Encryption (`v1.0.0`)

> **Experimental Notice:** SAKRYPT (`PQ1`) composes audited Rust cryptographic implementations of NIST FIPS 203 (`ML-KEM-1024`), NIST FIPS 204 (`ML-DSA-87`), `XChaCha20-Poly1305 secretstream`, `HKDF-SHA-256`, `AES-256-KW`, and `Argon2id v0x13` into a desktop application and custom container formats (`.sak`, `.sakvault`, `.sakkey`, `.saksig`, `.sakpub`). This software is **unaudited by an independent third-party** — read [docs/security-limitations.md](./docs/security-limitations.md) before relying on it for high-stakes workloads.

## Core Features

- **Zero Telemetry / 100% Offline:** Zero network calls anywhere; strict Content Security Policy, self-hosted fonts, offline QR sheets, and signed offline `.sakupdate` package inspection.
- **SAK ID (`M01`):** Dual separated keypairs per identity (`ML-KEM-1024` encryption + `ML-DSA-87` signing) sealed under Windows DPAPI + optional Argon2id secondary passphrase, canonical 64-char SHA-256 fingerprints, `.sakpub` export, and 3-part offline QR transport.
- **Multi-Recipient & Password `.sak` Containers (`M02`, `M03`):** Bounded-memory (`<= 96 MiB` RSS overhead on `10 GiB` files) chunked AEAD streaming, folder tree preservation, collision-safe restoration (`Rename` / `Skip`), Privacy Mode opaque recipient tokens + size-padding buckets, and crash-safe `.tmp` atomic publishing.
- **Secure Vaults `.sakvault` (`M05`):** Single-file encrypted storage with encrypted index, crash-safe atomic rewrites, `verify_vault_integrity`, inactivity auto-lock, and instant `Ctrl+L` key wipe.
- **Key Guardian `.sakkey` (`M06`):** Passphrase + optional `ML-KEM-1024` recovery-recipient encrypted identity backups, printable offline paper recovery worksheets, and fresh-machine restore.
- **Detached & Embedded `ML-DSA-87` Signatures (`M07`):** Sign any file (`.saksig`), inspect `.sak` signatures without decrypting, and export `.saksig.report` proofs clearly distinguishing `ValidVerified`, `ValidUnverified`, `Invalid`, and `Unsigned`.
- **Code-Split Lattice Laboratory (`M10`):** Interactive Canvas 2D/3D basis & CVP visualizer, Toy LWE noise simulator, Toy LLL matrix reducer, real hardware FIPS 203/204 benchmark charts, and JSON/CSV export (`8.94 KB gz` lazy chunk).

## Portable USB Quick-Start & Tradeoffs

1. Extract `SAKRYPT-1.0.0-portable-win64.zip` onto a USB drive (contains `sakrypt-desktop.exe` and `sakrypt.portable`).
2. Launching `sakrypt-desktop.exe` beside `sakrypt.portable` stores database metadata in `./sakrypt-data/`.
3. **Important DPAPI Portability Tradeoff:** Windows DPAPI seals private key blobs to **your current Windows user account on that specific PC**. If you carry a portable USB stick to a *different* Windows computer or account, restore your identity from your **Key Guardian `.sakkey` backup** (`Key Guardian -> Restore`) — moving DPAPI `.bin` blobs alone across machines will not unseal without a `.sakkey` backup!

## Reproducible Local Verification & Build

Requirements: Windows 10/11 x64, Rust `1.92+` (`1.98.1` verified), Node.js `22+`, `pnpm 10+`, VS Build Tools C++ / Windows SDK (`makensis` bundled via Tauri).

```powershell
pnpm install --frozen-lockfile
pnpm typecheck
pnpm lint
pnpm -r test
cargo test --workspace --locked --release -- --test-threads=1
pnpm --filter @sakrypt/desktop tauri build --bundles nsis
```

See [docs/architecture.md](./docs/architecture.md), [docs/cryptographic-design.md](./docs/cryptographic-design.md), [docs/file-format.md](./docs/file-format.md), [docs/key-management.md](./docs/key-management.md), [docs/benchmarks.md](./docs/benchmarks.md), [docs/threat-model.md](./docs/threat-model.md), and [docs/offline-operation.md](./docs/offline-operation.md).

## License

Licensed under the [MIT License](./LICENSE).
