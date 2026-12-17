# `.sak` v1 Container & `.saksig` Specification — SAKRYPT

This document specifies the exact byte-level layout, canonicalization rules, and parser validation invariants for `.sak` v1 encrypted containers and `.saksig` v1 detached signatures.

---

## 1. `.sak` v1 Binary Container Layout

All multi-byte integers are **big-endian** unless explicitly noted (e.g., libsodium-style framed stream chunk length prefixes use little-endian `u32`).

```
+-------------------------------------------------------------------+
| 01. Fixed Outer Header (48 bytes)                                 |
+-------------------------------------------------------------------+
| Section Table: section_count * 20 bytes                           |
+-------------------------------------------------------------------+
| 02. Recipient Information (SECTION_RECIPIENTS, type = 1)          |
+-------------------------------------------------------------------+
| 03. Encrypted Manifest (SECTION_MANIFEST, type = 2)               |
+-------------------------------------------------------------------+
| 04. Encrypted Payload (SECTION_PAYLOAD, type = 3)                 |
+-------------------------------------------------------------------+
| 05. Integrity Information (SECTION_INTEGRITY, type = 4)           |
+-------------------------------------------------------------------+
| 06. Padding Bytes (SECTION_PADDING, type = 6, optional)           |
+-------------------------------------------------------------------+
| 07. Digital Signature (SECTION_SIGNATURE, type = 5, optional)     |
+-------------------------------------------------------------------+
```

### 1.1 Fixed Outer Header (48 bytes)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `7` | `magic` | ASCII `"SAKRYPT"` (`53 41 4B 52 59 50 54`) |
| `7` | `2` | `format_version` | `u16` BE — must be `1`. Unknown versions fail with `E_FORMAT_VERSION`. |
| `9` | `4` | `profile_id` | ASCII `"PQ1\0"` (`50 51 31 00`). Unknown profiles fail with `E_PROFILE_UNSUPPORTED`. |
| `13` | `2` | `flags` | `u16` BE bitfield: `0x0001` Privacy Mode, `0x0002` Signed, `0x0004` Password Mode, `0x0008` Padded. Unknown bits fail. |
| `15` | `1` | `chunk_size_mib` | Must be `1`, `2`, `4`, `8`, or `16`. |
| `16` | `16` | `package_nonce` | Fresh 128-bit CSPRNG nonce binding slots, opaque IDs, and stream AAD. |
| `32` | `4` | `section_count` | `u32` BE (`4..=6`). |
| `36` | `12` | `reserved` | Must be all `0x00` bytes. |

### 1.2 Section Table Entries (20 bytes each)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `4` | `section_type` | `1` Recipients, `2` Manifest, `3` Payload, `4` Integrity, `5` Signature, `6` Padding |
| `4` | `8` | `offset` | `u64` BE byte offset from file start |
| `12` | `8` | `length` | `u64` BE byte length |

**Parser Hardening Rules:**
- Every `(offset + length)` uses checked `u64` arithmetic and must stay `<= total_file_len`.
- Duplicate `section_type` entries are rejected immediately.
- Overlapping sections, backward offsets, or uncovered gaps between table end and EOF are rejected.
- Metadata sections (`1`, `2`, `4`, `5`) are strictly capped at `16 MiB` (`16 * 1024 * 1024` bytes) before allocation.
- `SECTION_SIGNATURE (5)` must appear if and only if `flags & 0x0002 != 0`.
- `SECTION_PADDING (6)` must appear if and only if `flags & 0x0008 != 0`.

---

## 2. Section 02 — Recipient Information (`type = 1`)

- `slot_count: u16` BE (`1..=256`).
- Each slot begins with `slot_kind: u8`:
  - **`slot_kind = 1` (ML-KEM-1024 + HKDF + AES-256-KW):**
    - `opaque: u8` (`0` standard, `1` Privacy Mode)
    - `label_len: u16` BE (`<= 256`) + `label_utf8` (in Privacy Mode: hex of `HKDF(salt=package_nonce, ikm=fingerprint, info="SAKRYPT/PQ1/OPAQUE-ID")[..16]`)
    - `fp_len: u16` BE (`0` in Privacy Mode, `64` in standard mode) + `fp_ascii`
    - `kem_ciphertext: [u8; 1568]`
    - `wrapped_cek: [u8; 40]`
  - **`slot_kind = 2` (Argon2id + HKDF + AES-256-KW):**
    - `salt_len: u16` BE (`16`) + `salt: [u8; 16]`
    - `m_cost_kib: u32` BE
    - `t_cost: u32` BE
    - `p_cost: u32` BE
    - `wrapped_cek: [u8; 40]`

---

## 3. Section 03 — Encrypted Manifest (`type = 2`)

Compressed JSON manifest (`Deflate`) encrypted under `CEK` using a single `crypto_secretstream_xchacha20poly1305` stream with `AAD = package_nonce || b"MANIFEST"`:
- Framed as `[24B stream_header][4B ct_len LE][ct_bytes with TAG_FINAL]`.
- Plaintext JSON fields:
  - `entries`: ordered list of `{ relativePath: string, isDir: bool, sizeBytes: u64, sha256Hex: string }`
  - `totalPlaintextBytes`: `u64`
- Original filenames, directory hierarchy, and sizes never appear anywhere outside Section 03.

---

## 4. Section 04 — Encrypted Payload (`type = 3`)

Concatenated authenticated `crypto_secretstream_xchacha20poly1305` streams for each regular file entry in manifest order (`file_idx = 0..M-1`):
- Each file stream begins with its own fresh 24-byte `stream_header`.
- Followed by 1 or more `[4B chunk_ct_len LE][chunk_ct_bytes]` frames encrypted with `AAD = package_nonce || file_idx.to_be_bytes()`.
- The final chunk of each file carries `TAG_FINAL` (`0x03`). Even 0-byte files write one 17-byte authenticated `TAG_FINAL` chunk.

---

## 5. Section 05 — Integrity Information (`type = 4`, 80 bytes)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `32` | `payload_sha256` | SHA-256 over the entire Section 04 byte range |
| `32` | `32` | `manifest_sha256` | SHA-256 over the entire Section 03 byte range |
| `64` | `8` | `regular_file_count` | `u64` BE count of regular file streams in Section 04 |
| `72` | `8` | `payload_len` | `u64` BE byte length of Section 04 |

---

## 6. Section 06 — Privacy Padding (`type = 6`, optional)

Random/zero-padded bytes appended to round total file size up to the configured bucket (`64 KiB`, `1 MiB`, `16 MiB`, or next power-of-two `>= 64 KiB`).

---

## 7. Section 07 — Digital Signature (`type = 5`, 7,283 bytes, optional)

| Offset | Size | Field |
| --- | --- | --- |
| `0` | `64` | `signer_fingerprint_utf8` (64 uppercase hex bytes) |
| `64` | `2592` | `signer_vk_bytes` (FIPS 204 ML-DSA-87 verifying key) |
| `2656` | `4627` | `signature_bytes` (FIPS 204 ML-DSA-87 signature) |

### 7.1 Canonical Signing Digest Rules

To guarantee header fields, recipients, manifest, integrity digests, and ciphertext cannot be swapped or detached, `ML-DSA-87` signs (with context `b"SAKRYPT/PQ1/SIG-V1"`) the 32-byte SHA-256 digest of:
```
"SAKRYPT/PQ1/CONTAINER-SIG-V1"
|| fixed_outer_header_48B
|| section_02_recipients_bytes
|| section_03_manifest_bytes
|| section_05_integrity_bytes
|| padding_length_u64_be
```

---

## 8. Detached `.saksig` v1 Signature Format

JSON envelope (`schema = "SAKRYPT-SAKSIG-V1"`, `algorithm = "ML-DSA-87"`):
- Signs canonical digest `SHA-256("SAKRYPT/PQ1/DETACHED-SIG-V1" || target_size_u64_be || target_sha256_32B || signed_at_utf8)` under context `b"SAKRYPT/PQ1/SIG-V1"`.
- Verifying compares the canonical digest, verifies `ML-DSA-87`, and resolves the signer fingerprint against local contacts & own identities into one of three explicit outcomes: `valid_verified`, `valid_unverified`, or `invalid`.
