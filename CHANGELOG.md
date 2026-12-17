# Changelog

All notable changes to SAKRYPT (Project 1179) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-17

### Added
- **Phase 0–1 (Core Cryptographic Profile `PQ1` & Shell):** Strict workspace boundary (`crates/sakrypt-core`, `apps/desktop/src-tauri`, `packages/shared`, `apps/desktop/src`), Graphite Night & Daylight themes, self-hosted fonts, CSP/offline egress guard, `ML-KEM-1024`, `ML-DSA-87`, `XChaCha20-Poly1305 secretstream`, `HKDF-SHA-256`, `AES-256-KW`, and `Argon2id v0x13` verified against official NIST ACVP FIPS 203/204 & RFC vectors.
- **Phase 2 (SAK ID & Recipients):** Separate KEM/DSA keypairs sealed with Windows DPAPI + optional Argon2id passphrase, SQLite metadata store (`WAL`), `.sakpub` export/import, and 3-part offline QR sheet codec (`SAKQR1:1/3..3/3`).
- **Phase 3–4 (`.sak` v1 & Signatures):** Multi-recipient streaming containers (`1/2/4/8/16 MiB`), folder hierarchies, collision-safe `Rename`/`Skip`, Privacy Mode opaque tokens & padding buckets, detached `.saksig` & embedded `.sak` signatures + `.saksig.report`, deterministic 5,000-case fuzzing + libFuzzer harness, mid-stream crash/cancel recovery tests, and `10 GiB` sparse-file Peak RSS ceiling test (`+48.3 MiB`).
- **Phase 5 (Desktop Workflows):** 7-step `EncryptPage`, `DecryptPage`, `SignaturesPage`, 4-step skippable `OnboardingModal`, window-wide drag-and-drop router, 60 fps virtualized lists (`VirtualList`), sanitized operation history, `SettingsPage` + signed offline `.sakupdate` verifier.
- **Phase 6 (Secure Vaults & Key Guardian):** Encrypted `.sakvault` containers with crash-safe atomic rewrites, inactivity auto-lock & `Ctrl+L` key zeroization, Key Guardian `.sakkey` backups with printable recovery worksheets & trusted recovery recipient escrow, and live Security Audit checks.
- **Phase 7–8 (Lattice Lab & Production Release):** Lazy-loaded (`8.94 KB gz`) 2D/3D Canvas Lattice Geometry explorer, Toy LWE/LLL sims, live local FIPS 203/204 CPU benchmarks, full documentation suite (`docs/*.md`, `README.md`), NSIS uninstaller data-preservation guard (`hooks.nsh`), offline E2E verification, and portable USB `.zip` release bundle.
