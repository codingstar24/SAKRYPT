# Security Policy — SAKRYPT (Project 1179)

> **Important Notice:** SAKRYPT v1.0.0 is experimental, locally built software that has **not yet undergone an independent third-party cryptographic security audit**. Do not rely on unverified claims; review `docs/cryptographic-design.md`, `docs/threat-model.md`, and `docs/security-limitations.md` carefully before protecting critical data.

## Core Security Guarantees & Design Commitments

1. **No Master Keys or Backdoors:** There is no developer master key, recovery escrowing service, or universal administrative backdoor. Loss of private keys without a pre-prepared Key Guardian backup results in permanent data loss.
2. **Offline-Only Architecture:** SAKRYPT performs zero network calls at runtime. No keys, metadata, filenames, or crash reports ever leave your device.
3. **Standards-Based Cryptography (Profile `PQ1`):**
   - Key establishment: ML-KEM-1024 (NIST FIPS 203)
   - Digital signatures: ML-DSA-87 (NIST FIPS 204)
   - Streaming AEAD: XChaCha20-Poly1305 (`crypto_secretstream`)
   - Key derivation & wrapping: HKDF-SHA-256 (RFC 5869), AES-256 Key Wrap (RFC 3394), Argon2id (RFC 9106)
4. **NIST Standards Maintenance:** The SAKRYPT maintainers track NIST FIPS 203 and FIPS 204 errata, updates, and crate advisories over time rather than freezing an interpretation indefinitely. Cryptographic profile upgrades are introduced as explicit new profile IDs (never silent runtime downgrades).
5. **No Webview Crypto:** All secret material stays strictly inside `crates/sakrypt-core` in native Rust memory (zeroized after use) and DPAPI-protected OS storage.

## Known Out-of-Scope Threats

SAKRYPT cannot protect against:
- Malware, spyware, or keyloggers running on your operating system
- Compromise of the Windows user account or OS kernel while unlocked
- Someone reading files after you have decrypted them to disk
- Weak user-chosen passphrases in Password or Vault modes
- Physical seizure of an already-unlocked computer or memory dump while a vault is open

See `docs/security-limitations.md` and `docs/threat-model.md` for full analysis.

## Reporting Vulnerabilities

Because SAKRYPT is distributed as offline open-source software without an online bug tracker endpoint built into the application, report security issues out-of-band directly to the repository maintainers with reproduction details and affected version/commit hash.
