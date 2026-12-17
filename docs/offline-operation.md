# Offline Operation & Air-Gapped Transfer Guide

SAKRYPT operates with **zero outbound or inbound network requests** under any runtime path.

## 1. Enforcement Architecture

1. **Content Security Policy:** `apps/desktop/src-tauri/tauri.conf.json` locks `default-src 'self'`, `script-src 'self'`, `connect-src 'self' ipc: http://ipc.localhost`, `frame-src 'none'`, `object-src 'none'`, `form-action 'none'`.
2. **Self-Hosted Assets:** Variable `Inter` and `JetBrains Mono` (`woff2` latin subsets) live inside `apps/desktop/public/fonts/`. No external CDNs, font APIs, analytics beacons, or update checkers exist in JS or Rust.
3. **Static & E2E Enforcement:** Root `eslint.config.js` bans `fetch` and `crypto`; Cargo dependency tree excludes network HTTP client crates (`reqwest`, `hyper`, etc.); browser/E2E verification asserts `0` external URLs.

## 2. Offline Cross-Machine Workflows

- **Exchanging Keys (`.sakpub` / QR):** Export your `.sakpub` file to USB/SD card or generate a 3-part ISO-18004 QR paper sheet (`SAKQR1:1/3..3/3`), verify the canonical 64-hex SHA-256 fingerprint out-of-band (phone call, video, in-person), and click **Verify Fingerprint** inside Recipients.
- **Encrypted File Transfer (`.sak`):** Select recipients (optionally toggle Privacy Mode & padding bucket), sign with your `ML-DSA-87` SAK ID, write `.sak` to USB or email/messenger attachment, and verify + decrypt offline on the recipient's Windows PC.
- **Portable USB Mode (`sakrypt.portable`):** Placing an empty file named `sakrypt.portable` beside `sakrypt-desktop.exe` switches the data directory to `./sakrypt-data/` beside the executable (see `README.md` for DPAPI portability warning across Windows user accounts!).
- **Signed Offline Updates (`.sakupdate`):** Verify `.sakupdate` release manifests offline via **Settings → Verify .sakupdate Package**, validated using a pinned `ML-DSA-87` verifying key with strict anti-downgrade version enforcement.
