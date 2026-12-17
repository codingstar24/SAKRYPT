# Cryptographic Design — SAKRYPT Profile `PQ1`

## 1. Design Philosophy

SAKRYPT never invents production ciphers or ad-hoc AEAD constructions. Production security rests exclusively on standardized primitives assembled under explicit domain separation and versioned profile identifier **`PQ1`**.

## 2. Profile `PQ1` Primitive Matrix

| Responsibility | Standard / Algorithm | Crate & Pinned Version |
| --- | --- | --- |
| Key Establishment | **ML-KEM-1024** (NIST FIPS 203) | `ml-kem` `0.3.8` |
| Digital Signatures | **ML-DSA-87** (NIST FIPS 204) | `ml-dsa` `0.1.3` |
| Streaming Authenticated Encryption | **XChaCha20-Poly1305 secretstream** (libsodium construction) | `dryoc` `2.1.1` |
| Key Derivation | **HKDF-SHA-256** (RFC 5869) | `hkdf` `0.13.0` + `sha2` `0.11.3` |
| Key Wrapping | **AES-256 Key Wrap** (RFC 3394) | `aes-kw` `0.3.1` |
| Password KDF | **Argon2id v0x13** (RFC 9106) | `argon2` `0.6.0` |
| Integrity & Fingerprints | **SHA-256 / SHA3-256** | `sha2` `0.11.3`, `sha3` `0.12.0` |
| CSPRNG | OS Cryptographic RNG (`BCryptGenRandom` on Windows) | `getrandom` `0.4.4`, `rand` `0.10.5` |
| Memory Hygiene | Guaranteed volatile zeroization on drop | `zeroize` `1.9.2`, `subtle` `2.6.1` |

## 3. SAK ID Key Hierarchy

Each SAK ID consists of **two completely separate keypairs** generated from independent OS CSPRNG seeds:
1. **Encryption identity (`ML-KEM-1024`)**: 64-byte compact seed `d || z` (encapsulation key 1,568 bytes).
2. **Signing identity (`ML-DSA-87`)**: 32-byte compact seed `xi` (verifying key 2,592 bytes).

### Fingerprint Computation
Fingerprints are deterministic SHA-256 digests over canonical domain-separated public identity bytes:
```
SHA-256("SAKRYPT/SAKID/V1" || version(1B) || internal_id(16B) || len_be32(kem_ek) || kem_ek || len_be32(dsa_vk) || dsa_vk)
```
Rendered as 64 uppercase hexadecimal characters grouped in 8 blocks of 8 (`AB12CD34 EF56...`).

## 4. Multi-Recipient Key Wrapping (RFC 9936 Aligned)

Content is encrypted **once** under a fresh random 256-bit Content Encryption Key (**CEK**). For each recipient *i*:
1. Encapsulate against recipient *i*'s `ML-KEM-1024` public key: `(ct_i, ss_i) <- ML-KEM-1024.Encaps(ek_i)`.
2. Derive recipient Key Encryption Key using package nonce as salt and explicit domain separation:
   `KEK_i = HKDF-SHA-256(salt = package_nonce, ikm = ss_i, info = "SAKRYPT/PQ1/KEM-KEK")`.
3. Wrap the CEK with RFC 3394 AES-256 Key Wrap:
   `wrapped_cek_i = AES-256-KW(KEK_i, CEK)` (40 bytes including RFC 3394 64-bit integrity IV).

**Deviation note vs CMS ASN.1 (RFC 9936):** SAKRYPT uses the compact binary `.sak` v1 framing rather than BER/DER CMS `EnvelopedData` ASN.1 wrappers, preserving the exact cryptographic KEM → HKDF-SHA-256 → AES-256-KW composition specified in RFC 9936 (see ADR-007 in `docs/decisions.md`).

## 5. Password Mode & Argon2id Parameters

Passphrases never encrypt data directly:
1. Sample fresh 16-byte OS RNG `salt` and 16-byte `package_nonce`.
2. Derive 256-bit base key via Argon2id v0x13 (`Fast`: 64 MiB / t=2 / p=1, `Standard`: 256 MiB / t=4 / p=2, `Paranoid`: 512 MiB / t=4 / p=2).
3. Expand `KEK = HKDF-SHA-256(salt = package_nonce, ikm = base_key, info = "SAKRYPT/PQ1/PW-KEK")`.
4. Wrap random 256-bit `CEK` via `AES-256-KW(KEK, CEK)`.

## 6. Streaming File Encryption & Authentication

Files and manifests are encrypted with libsodium's `crypto_secretstream_xchacha20poly1305`:
- Unique 24-byte stream header per stream (`HChaCha20` subkey derivation + implicit nonce).
- Per-chunk 17-byte overhead (1-byte tag + 16-byte Poly1305 MAC), authenticated in sequence with internal nonce chaining so chunk reordering, deletion, duplication, and mid-stream truncation all fail verification.
- Final chunk carries `TAG_FINAL`; decryptors reject both premature EOF (missing `TAG_FINAL`) and trailing bytes past `TAG_FINAL`.
- Associated data (`AAD`) binds the `package_nonce` and file/stream index to every chunk.

## 7. Digital Signatures (`ML-DSA-87`)

- Hedged/randomized FIPS 204 signing (`sign_randomized` using OS RNG) with context `b"SAKRYPT/PQ1/SIG-V1"`.
- Package signatures bind canonicalized header fields (`version`, `profile`, `package_nonce`, `chunk_size_mib`, all recipient slots, and encrypted manifest/ciphertext SHA-256 digest) so header fields and ciphertext cannot be swapped independently.

## 8. Version & Algorithm Downgrade Policy

Both container `version` and `profile` (`"PQ1"`) are strictly matched on parse. Unknown versions return `E_FORMAT_VERSION`; unknown profiles return `E_PROFILE_UNSUPPORTED`. Silent fallback is impossible.
