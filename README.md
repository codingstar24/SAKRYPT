<div align="center">

<img src="./assets/branding/sakrypt-mark.svg" width="88" height="88" alt="SAKRYPT Logo" />

# SAKRYPT (`Project 1179`)

**Post-Quantum, Offline-First Desktop Encryption & Key Management (`v1.0.0`)**

*Zero network requests · Zero webview cryptography · Windows DPAPI + NIST FIPS 203/204 (`PQ1`)*

[Download Installer (.exe)](https://github.com/codingstar24/SAKRYPT/raw/main/downloads/SAKRYPT_1.0.0_x64-setup.exe) · [Download Standalone (.exe)](https://github.com/codingstar24/SAKRYPT/raw/main/downloads/sakrypt-desktop.exe) · [Portable USB (.zip)](https://github.com/codingstar24/SAKRYPT/raw/main/downloads/SAKRYPT-1.0.0-portable-win64.zip) · [Checksums](./downloads/SHA256SUMS.txt)

[Architecture](./docs/architecture.md) · [Crypto Design](./docs/cryptographic-design.md) · [File Formats](./docs/file-format.md) · [Benchmarks](./docs/benchmarks.md) · [Threat Model](./docs/threat-model.md) · [Limitations](./docs/security-limitations.md)

</div>

---

## Download & Run (`Windows 10/11 x64 — v1.0.0`)

| Distribution | Size | Best For | Direct 1-Click Download |
| --- | --- | --- | --- |
| **Windows Setup Installer** | `2.84 MiB` | Standard desktop install with Start Menu shortcuts & data-safe uninstaller | [Download `SAKRYPT_1.0.0_x64-setup.exe`](https://github.com/codingstar24/SAKRYPT/raw/main/downloads/SAKRYPT_1.0.0_x64-setup.exe) |
| **Standalone Desktop `.exe`** | `8.00 MiB` | Run directly with zero installation (`sakrypt-desktop.exe`) | [Download `sakrypt-desktop.exe`](https://github.com/codingstar24/SAKRYPT/raw/main/downloads/sakrypt-desktop.exe) |
| **Portable USB Archive** | `3.54 MiB` | Run off a USB drive (`sakrypt.portable` included; keeps data beside `.exe`) | [Download `SAKRYPT-1.0.0-portable-win64.zip`](https://github.com/codingstar24/SAKRYPT/raw/main/downloads/SAKRYPT-1.0.0-portable-win64.zip) |
| **SHA-256 Verification** | `282 B` | Verify download integrity locally (`Get-FileHash`) | [View `SHA256SUMS.txt`](./downloads/SHA256SUMS.txt) |

> [!IMPORTANT]
> **Experimental Cryptography Notice:** SAKRYPT composes audited Rust implementations of `ML-KEM-1024`, `ML-DSA-87`, `XChaCha20-Poly1305 secretstream`, `HKDF-SHA-256`, `AES-256-KW`, and `Argon2id v0x13` into custom desktop containers (`.sak`, `.sakvault`, `.sakkey`, `.saksig`, `.sakpub`). This software is **unaudited by an independent third party** — read [docs/security-limitations.md](./docs/security-limitations.md) before relying on it for high-stakes workloads.

## Live Walkthrough & Interface Preview

<div align="center">

<img src="./assets/media/sakrypt-demo.gif" width="90%" alt="SAKRYPT Live Walkthrough Demo" />

<sub><i>Real-time walkthrough of encrypting a file into an authenticated PQ1 <code>.sak</code> container (<a href="./assets/media/sakrypt-demo.mp4">download full HD MP4</a>).</i></sub>

</div>

<br />

<table>
  <tr>
    <td width="50%" align="center">
      <img src="./assets/media/overview.png" alt="SAKRYPT Overview Dashboard" />
      <br />
      <sub><b>Overview Dashboard</b> — SAK ID posture, backup alerts, quick actions & sanitized history</sub>
    </td>
    <td width="50%" align="center">
      <img src="./assets/media/encrypt-mode.png" alt="SAKRYPT 7-Step Encrypt Flow" />
      <br />
      <sub><b>7-Step Encrypt Flow</b> — Personal, Multi-Recipient (up to 256 slots), and Argon2id Password modes</sub>
    </td>
  </tr>
</table>

---

## Key Capabilities

| Module | What It Does | Cryptographic Guarantees |
| --- | --- | --- |
| **SAK ID (`M01`)** | Dual keypairs per identity sealed with Windows DPAPI + optional Argon2id passphrase | Separate `ML-KEM-1024` (enc) & `ML-DSA-87` (sig); canonical 64-hex SHA-256 fingerprints |
| **Encrypt & Share (`M02`/`M03`)** | Multi-recipient `.sak` v1 archives preserving folder trees & collision safety (`Rename`/`Skip`) | Bounded-memory streaming (`+48.3 MiB` RSS delta on `10 GiB`); authenticate-before-expose staging |
| **Privacy Mode** | Strips plaintext recipient hints & filenames; aligns container sizes (`64 KiB`–`Pow-2`) | Random-nonce HKDF opaque recipient IDs + Privacy Mode history scrubbing |
| **Secure Vaults (`M05`)** | Portable single-file `.sakvault` encrypted storage with crash-safe atomic rewrites | Argon2id → `AES-256-KW` CEK → encrypted item index, inactivity auto-lock & instant `Ctrl+L` wipe |
| **Key Guardian (`M06`)** | Offline `.sakkey` encrypted identity backups & printable recovery kits | Optional `ML-KEM-1024` trusted recovery escrow + fresh-machine DPAPI restore |
| **Signatures (`M07`)** | Detached `.saksig` & embedded `.sak` signatures + `.saksig.report` export | Clearly separates `ValidVerified`, `ValidUnverified`, `Invalid`, and `Unsigned` |
| **Lattice Lab (`M10`)** | Code-split (`8.94 KB gz`) 2D/3D Canvas lattice geometry, Toy LWE/LLL sims & live CPU charts | Completely isolated from production key/container state |

## Cryptographic Profile `PQ1`

| Role | Primitive | Standard / Parameters |
| --- | --- | --- |
| **Asymmetric KEM** | `ML-KEM-1024` (`ml-kem 0.3.8`) | NIST FIPS 203 (Category 5, 256-bit post-quantum target) |
| **Digital Signatures** | `ML-DSA-87` (`ml-dsa 0.1.3`) | NIST FIPS 204 (Category 5, pure/hedged deterministic checks) |
| **Bulk Stream AEAD** | `XChaCha20-Poly1305 secretstream` (`dryoc 2.1.1`) | Chunked AEAD rekeying, ordering & truncation protection |
| **Key Derivation / Wrap** | `Argon2id v0x13` + `HKDF-SHA-256` + `AES-256-KW` | Standard `m=256 MiB, t=4, p=2` (`640.6 ms` measured); RFC 5869 & RFC 3394 |
| **Local Key Sealing** | Windows DPAPI (`CryptProtectData`) + SQLite `WAL` | Zero plaintext keys in database or webview |

## Measured Hardware Metrics (`v1.0.0`)

Measured directly on Windows 11 x64 (`AMD Ryzen 5 6600H`, NVMe QLC SSD) — see full tables and honest caveats in [docs/benchmarks.md](./docs/benchmarks.md):

- **NSIS Installer / Portable ZIP:** `2.84 MiB` setup executable · `3.54 MiB` portable bundle
- **Cold-Start Median (10 runs):** `50 ms` to interactive shell (`[434, 52, 51, 50, 48, 51, 50, 50, 58, 49]`)
- **Stream AEAD Throughput:** `2.39 GiB/s` encrypt / `2.42 GiB/s` decrypt (in-memory 4 MiB Criterion); `413.3 MB/s` enc / `463.9 MB/s` dec (512 MiB disk SLC cache)
- **`10 GiB` Streaming Overhead:** `+48.3 MiB` Peak RSS delta above baseline (`<= 96 MiB` budget)
- **Webview JS Bundle:** `121.97 KB gz` initial shell · `8.94 KB gz` lazy Lattice Lab route · `0` external network requests verified via Chrome DevTools E2E

## Repository Structure

```text
├── crates/sakrypt-core/     # Post-quantum cryptography, .sak/.sakvault/.sakkey/.saksig codecs, DPAPI, SQLite
├── apps/desktop/
│   ├── src/                 # React 18 + TypeScript 5 + pure CSS UI (zero cryptography)
│   └── src-tauri/           # Thin Tauri 2 host, IPC commands, tray, NSIS hooks
├── packages/shared/         # Zod schemas & shared typed IPC definitions
├── research/lattice-lab/    # Standalone 2D/3D lattice reduction, LWE & LLL math module
├── tests/
│   ├── test-vectors/        # Official NIST ACVP FIPS 203/204 vectors + .sak v1 interoperability vectors
│   ├── fuzz/                # libFuzzer target + seed corpus for .sak binary parser
│   └── e2e/                 # Headless Chromium zero-network-egress verification
└── docs/                    # Architecture, Crypto Design, Binary Spec, Key Management, Threat Model, Benchmarks
```

## Portable USB Mode & Reproducible Local Build

Placing an empty `sakrypt.portable` file beside `sakrypt-desktop.exe` switches metadata storage to `./sakrypt-data/`. Because Windows DPAPI binds local key blobs to a specific Windows user SID, always export an offline Key Guardian `.sakkey` backup before transferring keys across machines.

**Build & Verify From Source (Windows x64 — Rust `1.92+`, Node `22+`, `pnpm 10+`):**

```powershell
pnpm install --frozen-lockfile
pnpm typecheck
pnpm lint
pnpm -r test
cargo test --workspace --locked --release -- --test-threads=1
pnpm --filter @sakrypt/desktop tauri build --bundles nsis
```

## Documentation & License

- [System Architecture](./docs/architecture.md) · [Cryptographic Design](./docs/cryptographic-design.md) · [Binary Formats (`.sak` / `.saksig`)](./docs/file-format.md)
- [Key Management](./docs/key-management.md) · [Offline Operation](./docs/offline-operation.md) · [Threat Model](./docs/threat-model.md) · [Security Limitations](./docs/security-limitations.md) · [Benchmarks](./docs/benchmarks.md) · [Dependencies](./docs/dependencies.md)
- Released under the [MIT License](./LICENSE).
