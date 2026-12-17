# Key Management & Storage Architecture — SAKRYPT

## 1. SAK ID Structure (Separation of Keys)

Every SAK ID maintains two cryptographically independent keypairs:
1. **Encryption Identity (`ML-KEM-1024`)**: 64-byte compact seed `d || z` (`DecapsulationKey`), generating a 1,568-byte encapsulation public key.
2. **Signing Identity (`ML-DSA-87`)**: 32-byte compact seed `xi` (`SigningKey`), generating a 2,592-byte verifying public key.

Encryption keys never sign; signing keys never decrypt or encapsulate.

## 2. At-Rest Private Key Protection (Windows DPAPI)

- Private key seeds are **never** stored in plaintext on disk and **never** written into SQLite (`sakrypt.db`).
- Each SAK ID's seeds are sealed into `<data_dir>/keys/<id>.dpapi` via Windows `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN`) with domain entropy (`SAKRYPT/DPAPI/KEY-V1`).
- **High-Security Option:** Users can attach an optional secondary **Argon2id passphrase layer** (`256 MiB, t=4, p=2`) + `XChaCha20-Poly1305 secretstream` wrapping inside the DPAPI envelope.
- **Portable Tradeoff (Cross-Machine):** Because Windows DPAPI ties key decryption to the active Windows user profile and machine credentials, moving a portable USB drive to a second Windows computer requires restoring the identity from a **Key Guardian** encrypted `.sakkey` backup or printable recovery kit.

## 3. In-Memory Lifecycle

- All secret seed structs (`IdentitySecretSeeds`, `Zeroizing<[u8; 32]>`) implement `Zeroize` + `ZeroizeOnDrop`.
- `Debug` formatting on `IdentitySecretSeeds` explicitly redacts key bytes (`[REDACTED]`).
- Private seeds never leave `crates/sakrypt-core`; the WebView2 UI receives only public metadata, public keys, and SHA-256 fingerprints.

## 4. Public Identity Exchange (`.sakpub`, QR, Clipboard)

- **Fingerprint:** SHA-256 over `"SAKRYPT/SAKID/V1" || version || internal_id || kem_ek || dsa_vk`, displayed as 64 uppercase hex characters in 8 groups of 8.
- **Trust Model:** Importing a public bundle never establishes ownership trust. All imported contacts enter SQLite in an `unverified` (amber) state until the user explicitly confirms an out-of-band fingerprint match (`verified`, green).
- **QR Transport:** Deflated `SAKPUBZ1:` bundles are partitioned into 3 ISO-18004 QR frames (`SAKQR1:1/3..3/3`) on a single downloadable PNG identity sheet so full 4.18 KB post-quantum public keys round-trip cleanly offline.

## 5. Backup & Recovery Discipline (Key Guardian)

- Backup staleness is tracked automatically (`updated_at > last_backup_at` or `last_backup_at IS NULL`).
- Recovery must be arranged **before** key loss or OS reinstallation; there is no developer master key or cloud escrow.
- Recovering a lost key does not undo prior compromise if an attacker already exfiltrated the private key.
