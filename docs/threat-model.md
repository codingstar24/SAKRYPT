# Threat Model — SAKRYPT (Project 1179)

## 1. Security Goals

SAKRYPT (`PQ1`) is engineered to protect files, multi-recipient encrypted archives (`.sak`), single-file encrypted vaults (`.sakvault`), private key backups (`.sakkey`), and authorship proofs (`.saksig`) for **offline Windows x64 users** against:

1. **Harvest-Now, Decrypt-Later Quantum Adversaries:** `ML-KEM-1024` (NIST FIPS 203, Category 5) wraps 256-bit random Content Encryption Keys (`CEK`), while symmetric bulk encryption uses 256-bit `XChaCha20-Poly1305` (`secretstream`) and `AES-256-KW` (RFC 3394).
2. **Recipient & Payload Tampering / Truncation:** Every `.sak` chunk (`secretstream`), encrypted manifest, integrity digest block, and vault blob carries Poly1305 AEAD tags plus SHA-256 verification verified **before** publishing plaintext files out of crash-safe staging directories.
3. **Offline Brute-Force Guessing of Passphrases:** Password-protected `.sak`, `.sakvault`, and `.sakkey` files derive keys with `Argon2id v0x13` (`Standard` preset `m=256 MiB, t=4, p=2` measured at `640.6 ms` on Ryzen 5 6600H).
4. **Recipient & Filename Leakage in Transit (Privacy Mode):** Enabling Privacy Mode replaces plaintext recipient names/fingerprints in Section 02 with random-nonce HKDF opaque identifiers (`INFO_OPAQUE_RECIPIENT_ID`), omits plaintext filenames from operation logs, and optionally rounds file sizes to fixed buckets (`64 KiB` / `1 MiB` / `16 MiB` / `Pow-2`).
5. **Key Substitution & Spoofing:** Imported `.sakpub` contacts always start strictly `unverified` until explicit out-of-band SHA-256 fingerprint verification. `ML-DSA-87` verification clearly separates `Valid — Signer Verified`, `Valid Math — Identity Unverified`, `Invalid`, and `Unsigned`.

## 2. Trust Boundaries

- **WebView2 UI (`apps/desktop/src`) vs Native Core (`crates/sakrypt-core`):** UI contains **zero cryptography** (`eslint` enforces ban on `crypto`/`fetch`), runs under strict CSP (`default-src 'self'`), and communicates strictly via schema-validated Tauri IPC commands.
- **Public Exchange vs Secret Seeds:** `ML-KEM-1024` encapsulation keys and `ML-DSA-87` verifying keys are strictly separate (`kem_seed` never signs, `dsa_seed` never decapsulates) and zeroized in RAM via `zeroize`.
- **OS Account Isolation (Standard Mode):** Private key seeds at rest are sealed with `CryptProtectData` (Windows DPAPI `CRYPTPROTECT_UI_FORBIDDEN`) and optionally double-wrapped under an Argon2id passphrase.

## 3. Threats Explicitly Out of Scope (§7)

See [security-limitations.md](./security-limitations.md) for the complete non-claims list (compromised/malware-infected OS kernel, live memory forensics while a vault is unlocked, weak passphrases, traffic analysis, un-encrypted original files left on disk by the user).
