//! Full `.sak` v1 binary container codec, fuzz-hardened parser, and bounded-memory streaming engine (§8.6, §9).

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::identity::IdentityManager;
use crate::kdf::{
    ARGON2_SALT_LEN, ArgonParamsSpec, ArgonPreset, INFO_PW_KEK, WRAPPED_KEY_LEN, constant_time_eq,
    derive_argon2id_key, fill_os_random, hkdf_sha256_32, random_256, unwrap_cek, wrap_cek,
};
use crate::pqc::{
    IdentitySecretSeeds, MLDSA87_SIG_LEN, MLDSA87_VK_LEN, MLKEM1024_CT_LEN, PQ1_SIG_CONTEXT,
    PublicBundle, RecipientKemEnvelope, kem_decapsulate_and_unwrap, kem_encapsulate_and_wrap,
    sign_mldsa87, verify_mldsa87,
};
use crate::stream::{
    STREAM_ABYTES, STREAM_HEADER_LEN, SecretStreamPull, SecretStreamPush, read_chunk_exact,
    validate_chunk_size_mib,
};
use crate::{SakError, SakErrorCode, SakResult};

/// Fixed outer header byte size (`48` bytes).
pub const OUTER_HEADER_LEN: usize = 48;
/// Each section table entry is `20` bytes (`4B type + 8B offset + 8B length`).
pub const SECTION_ENTRY_LEN: usize = 20;
/// Maximum allowed byte length for metadata sections (prevents hostile OOM during parsing).
pub const MAX_METADATA_SECTION_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum decompressed manifest size (`32 MiB`).
pub const MAX_MANIFEST_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
/// Maximum recipient slots per container.
pub const MAX_RECIPIENT_SLOTS: usize = 256;

const MAGIC: &[u8; 7] = b"SAKRYPT";
const FORMAT_VERSION: u16 = 1;
const PROFILE_BYTES: &[u8; 4] = b"PQ1\0";

const FLAG_PRIVACY_MODE: u16 = 0x0001;
const FLAG_SIGNED: u16 = 0x0002;
const FLAG_PASSWORD_MODE: u16 = 0x0004;
const FLAG_PADDED: u16 = 0x0008;
const KNOWN_FLAGS_MASK: u16 = FLAG_PRIVACY_MODE | FLAG_SIGNED | FLAG_PASSWORD_MODE | FLAG_PADDED;

const SECTION_RECIPIENTS: u32 = 1;
const SECTION_MANIFEST: u32 = 2;
const SECTION_PAYLOAD: u32 = 3;
const SECTION_INTEGRITY: u32 = 4;
const SECTION_SIGNATURE: u32 = 5;
const SECTION_PADDING: u32 = 6;
const INTEGRITY_SECTION_LEN: usize = 80;
const SIGNATURE_SECTION_LEN: usize = 64 + MLDSA87_VK_LEN + MLDSA87_SIG_LEN;

/// Privacy Mode size-padding bucket options (§8.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PrivacyPaddingBucket {
    /// No artificial padding added.
    #[default]
    None,
    /// Round container up to 64 KiB boundary.
    #[serde(rename = "64kb")]
    Kb64,
    /// Round container up to 1 MiB boundary.
    #[serde(rename = "1mb")]
    Mb1,
    /// Round container up to 16 MiB boundary.
    #[serde(rename = "16mb")]
    Mb16,
    /// Round container up to next power-of-two size (>= 64 KiB).
    Pow2,
}

impl PrivacyPaddingBucket {
    /// Computes padding bytes needed to reach the bucket ceiling given `current_size`.
    #[must_use]
    pub fn padding_for_size(self, current_size: u64) -> u64 {
        let align_up = |val: u64, align: u64| -> u64 {
            let rem = val % align;
            if rem == 0 { 0 } else { align - rem }
        };
        match self {
            Self::None => 0,
            Self::Kb64 => align_up(current_size, 64 * 1024),
            Self::Mb1 => align_up(current_size, 1024 * 1024),
            Self::Mb16 => align_up(current_size, 16 * 1024 * 1024),
            Self::Pow2 => {
                let min_target = 64 * 1024u64;
                if current_size <= min_target {
                    min_target - current_size
                } else {
                    current_size
                        .checked_next_power_of_two()
                        .map_or(0, |p| p - current_size)
                }
            }
        }
    }
}

/// Collision handling mode during decryption (§7.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OverwritePolicy {
    /// Automatically choose `name (1).ext` when destination exists.
    #[default]
    Rename,
    /// Skip existing files without overwriting.
    Skip,
}

/// Signature verification outcome (§8.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureOutcome {
    /// Math valid AND signer matches verified contact or local identity.
    ValidVerified,
    /// Math valid, signer is unknown or unverified locally.
    ValidUnverified,
    /// Signature invalid, tampered, or key malformed.
    Invalid,
    /// Package is unsigned.
    Unsigned,
}

/// Live streaming job progress snapshot throttled to <= 10 Hz (§5 P9, §21).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobProgressSnapshot {
    /// Unique job identifier.
    pub job_id: String,
    /// Operation type (`encrypt` | `decrypt`).
    pub kind: String,
    /// Current pipeline phase.
    pub phase: String,
    /// Plaintext/payload bytes processed so far.
    pub bytes_done: u64,
    /// Total expected bytes.
    pub bytes_total: u64,
    /// Files completed so far.
    pub files_done: usize,
    /// Total files in operation.
    pub files_total: usize,
    /// Sanitized current file basename (or `None` during privacy phases).
    pub current_file: Option<String>,
    /// Moving throughput in bytes/sec.
    pub speed_bps: f64,
    /// Estimated milliseconds remaining.
    pub eta_ms: u64,
    /// Optional error message.
    pub error_message: Option<String>,
    /// Non-fatal per-file warnings (e.g. skipped locked files).
    pub warnings: Vec<String>,
    /// Signature outcome (decrypt).
    pub signature_outcome: Option<SignatureOutcome>,
    /// Signer display name if known.
    pub signer_display_name: Option<String>,
    /// Signer fingerprint if signed.
    pub signer_fingerprint: Option<String>,
    /// Output `.sak` path or destination folder.
    pub output_path: Option<String>,
}

/// Recipient slot stored in binary Section 02.
#[derive(Debug, Clone)]
pub enum ContainerRecipientSlot {
    /// ML-KEM-1024 recipient slot.
    Kem {
        /// Recipient label (or HKDF opaque identifier when `opaque == true`).
        label: String,
        /// Privacy Mode opaque indicator.
        opaque: bool,
        /// 64-char hex fingerprint (empty when `opaque == true`).
        fingerprint: String,
        /// Encapsulated secret + wrapped CEK.
        envelope: RecipientKemEnvelope,
    },
    /// Argon2id password slot.
    Password {
        /// 16-byte random salt.
        salt: Vec<u8>,
        /// Explicit Argon2id parameters.
        argon_params: ArgonParamsSpec,
        /// 40-byte AES-256-KW wrapped CEK.
        wrapped_cek: [u8; WRAPPED_KEY_LEN],
    },
}

/// Parsed `.sak` v1 container header & sections (validated without reading full payload into RAM).
#[derive(Debug, Clone)]
pub struct ParsedContainer {
    /// Fixed outer 48 bytes (exact bytes for signature canonicalization).
    pub outer_header_bytes: [u8; OUTER_HEADER_LEN],
    /// Format version (`1`).
    pub version: u16,
    /// Cryptographic profile (`PQ1`).
    pub profile: String,
    /// Flag bitfield.
    pub flags: u16,
    /// Chunk size in MiB.
    pub chunk_size_mib: u8,
    /// Package nonce (`16` bytes).
    pub package_nonce: [u8; 16],
    /// Section offsets and lengths.
    pub sections: Vec<(u32, u64, u64)>,
    /// Raw Section 02 bytes.
    pub recipients_raw: Vec<u8>,
    /// Parsed Section 02 slots.
    pub slots: Vec<ContainerRecipientSlot>,
    /// Raw Section 03 encrypted manifest bytes.
    pub manifest_raw: Vec<u8>,
    /// Payload section `(offset, length)`.
    pub payload_range: (u64, u64),
    /// Raw Section 05 integrity bytes (`80` bytes).
    pub integrity_raw: [u8; INTEGRITY_SECTION_LEN],
    /// Parsed SHA-256 digest of Section 04 payload.
    pub payload_sha256: [u8; 32],
    /// Parsed SHA-256 digest of Section 03 manifest.
    pub manifest_sha256: [u8; 32],
    /// Regular file count inside payload.
    pub regular_file_count: u64,
    /// Padding length (`0` if unpadded).
    pub padding_len: u64,
    /// Optional Section 07 embedded signature.
    pub signature: Option<(String, Vec<u8>, Vec<u8>)>,
}

/// Manifest entry encrypted inside Section 03.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestEntry {
    /// Safe normalized relative path (`/`-separated).
    pub relative_path: String,
    /// True for directory entries.
    pub is_dir: bool,
    /// Plaintext byte length (`0` for directories).
    pub size_bytes: u64,
    /// Plaintext SHA-256 hex digest (`""` for directories).
    pub sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedManifest {
    entries: Vec<ManifestEntry>,
    total_plaintext_bytes: u64,
}

/// Safe public inspection summary returned before decrypting (`M04`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageInspection {
    /// File path inspected.
    pub path: String,
    /// Format version (`1`).
    pub format_version: u16,
    /// Profile identifier (`PQ1`).
    pub profile: String,
    /// Detected encryption mode (`personal` | `recipient` | `password`).
    pub mode: String,
    /// True if Privacy Mode flag is set.
    pub privacy_mode: bool,
    /// True if embedded ML-DSA-87 signature exists.
    pub signed: bool,
    /// Number of recipient/password slots.
    pub recipient_count: usize,
    /// Recipient labels and detected matching local SAK IDs.
    pub recipient_hints: Vec<RecipientHint>,
    /// Total file size on disk.
    pub file_size_bytes: u64,
    /// Signer fingerprint if signed.
    pub signer_fingerprint: Option<String>,
}

/// Single recipient hint displayed in the Decrypt screen.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientHint {
    /// Display name or opaque hex identifier.
    pub label: String,
    /// True in Privacy Mode.
    pub opaque: bool,
    /// Matching local SAK ID id if detected locally.
    pub eligible_local_identity_id: Option<String>,
    /// Matching local SAK ID name if detected locally.
    pub eligible_local_identity_name: Option<String>,
}

/// Encryption parameters supplied to the streaming container engine.
pub struct EncryptContainerParams {
    /// Input file and/or directory paths.
    pub input_paths: Vec<PathBuf>,
    /// Final destination `.sak` file path.
    pub output_path: PathBuf,
    /// Mode (`personal` | `recipient` | `password`).
    pub mode: String,
    /// Sender/self identity seeds when personal, include-self, or signed.
    pub self_identity: Option<(String, PublicBundle)>,
    /// Recipient list `(label, PublicBundle)`.
    pub recipients: Vec<(String, PublicBundle)>,
    /// Passphrase for password mode.
    pub password: Option<Zeroizing<String>>,
    /// Argon2id preset for password mode.
    pub argon_preset: ArgonPreset,
    /// Signer seeds + fingerprint when signing.
    pub signer: Option<(IdentitySecretSeeds, String)>,
    /// Enable Privacy Mode (opaque recipient IDs + minimal outer name/meta).
    pub privacy_mode: bool,
    /// Padding bucket.
    pub padding_bucket: PrivacyPaddingBucket,
    /// Chunk size (`1 | 2 | 4 | 8 | 16` MiB).
    pub chunk_size_mib: u32,
}

/// Decryption parameters supplied to the streaming container engine.
pub struct DecryptContainerParams {
    /// Path to `.sak` file.
    pub package_path: PathBuf,
    /// Destination directory where restored files will be moved atomically after authentication.
    pub output_dir: PathBuf,
    /// Candidate local identity seeds (when not password mode).
    pub identity: Option<IdentitySecretSeeds>,
    /// Passphrase (when password mode).
    pub password: Option<Zeroizing<String>>,
    /// Collision handling policy.
    pub overwrite_policy: OverwritePolicy,
}

/// Result returned on successful `.sak` decryption.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptOutcome {
    /// Destination directory path.
    pub output_dir: String,
    /// Number of files restored.
    pub files_restored: usize,
    /// Total plaintext bytes restored.
    pub bytes_restored: u64,
    /// Signature verification result.
    pub signature_outcome: SignatureOutcome,
    /// Signer fingerprint if signed.
    pub signer_fingerprint: Option<String>,
}

/// Queries free disk bytes at `path`'s volume on Windows (`GetDiskFreeSpaceExW`), returning `None` on non-Windows.
#[cfg(windows)]
#[allow(unsafe_code)]
fn available_disk_bytes(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows::core::PCWSTR;

    let mut check_path = path.to_path_buf();
    while !check_path.exists() {
        let Some(parent) = check_path.parent() else {
            break;
        };
        check_path = parent.to_path_buf();
    }
    let wide: Vec<u16> = check_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_avail = 0u64;
    // SAFETY: `wide` is NUL-terminated UTF-16 valid for the call; `free_avail` is a valid stack pointer.
    let ok = unsafe {
        GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), Some(&mut free_avail), None, None).is_ok()
    };
    ok.then_some(free_avail)
}

#[cfg(not(windows))]
fn available_disk_bytes(_path: &Path) -> Option<u64> {
    None
}

fn check_disk_space(dest: &Path, required_bytes: u64) -> SakResult<()> {
    let target_dir = dest.parent().unwrap_or(dest);
    if let Some(avail) = available_disk_bytes(target_dir) {
        let margin = 4 * 1024 * 1024u64;
        if avail < required_bytes.saturating_add(margin) {
            return Err(SakError::new(
                SakErrorCode::EDiskSpace,
                format!(
                    "Insufficient disk space: need ~{} MiB plus margin, only {} MiB available.",
                    required_bytes / (1024 * 1024) + 4,
                    avail / (1024 * 1024)
                ),
            ));
        }
    }
    Ok(())
}

struct CollectedInputs {
    entries: Vec<(Option<PathBuf>, ManifestEntry)>,
    total_bytes: u64,
    warnings: Vec<String>,
}

fn collect_inputs(input_paths: &[PathBuf]) -> SakResult<CollectedInputs> {
    if input_paths.is_empty() {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "At least one input file or folder is required.",
        ));
    }

    let mut raw_items: Vec<(Option<PathBuf>, String, bool, u64)> = Vec::new();
    let mut warnings = Vec::new();
    let mut used_roots: HashSet<String> = HashSet::new();

    for root in input_paths {
        if !root.exists() {
            warnings.push(format!("Skipped missing path: {}", root.display()));
            continue;
        }
        let base_name = root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("item")
            .to_string();
        let mut root_name = base_name.clone();
        let mut idx = 2usize;
        while used_roots.contains(&root_name) {
            root_name = format!("{base_name} ({idx})");
            idx += 1;
        }
        used_roots.insert(root_name.clone());

        if root.is_file() {
            match std::fs::metadata(root) {
                Ok(meta) => {
                    raw_items.push((Some(root.clone()), root_name, false, meta.len()));
                }
                Err(_) => warnings.push(format!("Unreadable file skipped: {}", root.display())),
            }
        } else if root.is_dir() {
            collect_dir_recursive(root, &root_name, &mut raw_items, &mut warnings)?;
        }
    }

    if raw_items.is_empty() {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "No readable files or folders found in selection.",
        ));
    }

    // Parallel SHA-256 hashing across regular files via rayon (bounded 1 MiB read buffers per worker).
    let computed: Vec<SakResult<(Option<PathBuf>, ManifestEntry)>> = raw_items
        .into_par_iter()
        .map(|(src_opt, rel_path, is_dir, size_bytes)| {
            if is_dir {
                return Ok((
                    None,
                    ManifestEntry {
                        relative_path: rel_path,
                        is_dir: true,
                        size_bytes: 0,
                        sha256_hex: String::new(),
                    },
                ));
            }
            let src = src_opt.as_ref().ok_or_else(|| {
                SakError::new(
                    SakErrorCode::EInternal,
                    "Missing file path for regular entry.",
                )
            })?;
            let digest = hash_file_sha256(src)?;
            Ok((
                Some(src.clone()),
                ManifestEntry {
                    relative_path: rel_path,
                    is_dir: false,
                    size_bytes,
                    sha256_hex: digest,
                },
            ))
        })
        .collect();

    let mut entries = Vec::with_capacity(computed.len());
    let mut total_bytes = 0u64;
    for item in computed {
        let pair = item?;
        total_bytes = total_bytes.saturating_add(pair.1.size_bytes);
        entries.push(pair);
    }

    Ok(CollectedInputs {
        entries,
        total_bytes,
        warnings,
    })
}

fn collect_dir_recursive(
    dir: &Path,
    rel_prefix: &str,
    out: &mut Vec<(Option<PathBuf>, String, bool, u64)>,
    warnings: &mut Vec<String>,
) -> SakResult<()> {
    out.push((None, rel_prefix.to_string(), true, 0));
    let mut dir_entries: Vec<_> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(Result::ok).collect(),
        Err(_) => {
            warnings.push(format!("Unreadable folder skipped: {}", dir.display()));
            return Ok(());
        }
    };
    dir_entries.sort_by_key(|e| e.file_name());

    for entry in dir_entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = format!("{rel_prefix}/{name}");
        if path.is_dir() {
            collect_dir_recursive(&path, &rel, out, warnings)?;
        } else if path.is_file() {
            match File::open(&path).and_then(|f| f.metadata()) {
                Ok(meta) => out.push((Some(path), rel, false, meta.len())),
                Err(_) => warnings.push(format!(
                    "Locked/unreadable file skipped: {}",
                    path.display()
                )),
            }
        }
    }
    Ok(())
}

/// Streams SHA-256 of any file using a 1 MiB stack/heap buffer (bounded memory even for 100 GB files).
///
/// # Errors
///
/// Returns [`SakErrorCode::EIo`] if the file cannot be read.
pub fn hash_file_sha256(path: &Path) -> SakResult<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = read_chunk_exact(&mut f, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn encode_recipients_section(slots: &[ContainerRecipientSlot]) -> SakResult<Vec<u8>> {
    if slots.is_empty() || slots.len() > MAX_RECIPIENT_SLOTS {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Recipient slot count must be between 1 and 256.",
        ));
    }
    let mut out = Vec::with_capacity(slots.len() * 1700);
    out.extend_from_slice(&(slots.len() as u16).to_be_bytes());
    for slot in slots {
        match slot {
            ContainerRecipientSlot::Kem {
                label,
                opaque,
                fingerprint,
                envelope,
            } => {
                out.push(0x01);
                out.push(u8::from(*opaque));
                let lb = label.as_bytes();
                if lb.len() > 256 {
                    return Err(SakError::new(
                        SakErrorCode::EInvalidInput,
                        "Recipient label exceeds 256 bytes.",
                    ));
                }
                out.extend_from_slice(&(lb.len() as u16).to_be_bytes());
                out.extend_from_slice(lb);
                let fb = fingerprint.as_bytes();
                out.extend_from_slice(&(fb.len() as u16).to_be_bytes());
                out.extend_from_slice(fb);
                if envelope.kem_ciphertext.len() != MLKEM1024_CT_LEN
                    || envelope.wrapped_cek.len() != WRAPPED_KEY_LEN
                {
                    return Err(SakError::new(
                        SakErrorCode::ECrypto,
                        "Internal KEM envelope size invariant failed.",
                    ));
                }
                out.extend_from_slice(&envelope.kem_ciphertext);
                out.extend_from_slice(&envelope.wrapped_cek);
            }
            ContainerRecipientSlot::Password {
                salt,
                argon_params,
                wrapped_cek,
            } => {
                out.push(0x02);
                out.extend_from_slice(&(salt.len() as u16).to_be_bytes());
                out.extend_from_slice(salt);
                out.extend_from_slice(&argon_params.m_cost_kib.to_be_bytes());
                out.extend_from_slice(&argon_params.t_cost.to_be_bytes());
                out.extend_from_slice(&argon_params.p_cost.to_be_bytes());
                out.extend_from_slice(wrapped_cek);
            }
        }
    }
    Ok(out)
}

fn decode_recipients_section(raw: &[u8]) -> SakResult<Vec<ContainerRecipientSlot>> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> SakResult<&[u8]> {
        let end = pos.checked_add(n).ok_or_else(|| {
            SakError::new(SakErrorCode::EFormatVersion, "Header offset overflow.")
        })?;
        let slice = raw.get(*pos..end).ok_or_else(|| {
            SakError::new(
                SakErrorCode::EAuthFailed,
                "Truncated recipient section in .sak container.",
            )
        })?;
        *pos = end;
        Ok(slice)
    };
    let take_u16 = |pos: &mut usize| -> SakResult<u16> {
        let b = take(pos, 2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    };
    let take_u32 = |pos: &mut usize| -> SakResult<u32> {
        let b = take(pos, 4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };

    let slot_count = usize::from(take_u16(&mut pos)?);
    if slot_count == 0 || slot_count > MAX_RECIPIENT_SLOTS {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Invalid recipient slot count in container.",
        ));
    }

    let mut slots = Vec::with_capacity(slot_count);
    for _ in 0..slot_count {
        let kind = take(&mut pos, 1)?[0];
        match kind {
            0x01 => {
                let opaque = match take(&mut pos, 1)?[0] {
                    0 => false,
                    1 => true,
                    _ => {
                        return Err(SakError::new(
                            SakErrorCode::EAuthFailed,
                            "Invalid recipient opaque flag.",
                        ));
                    }
                };
                let label_len = usize::from(take_u16(&mut pos)?);
                if label_len > 256 {
                    return Err(SakError::new(
                        SakErrorCode::EAuthFailed,
                        "Recipient label exceeds bounds.",
                    ));
                }
                let label =
                    String::from_utf8(take(&mut pos, label_len)?.to_vec()).map_err(|_| {
                        SakError::new(
                            SakErrorCode::EAuthFailed,
                            "Invalid UTF-8 in recipient label.",
                        )
                    })?;
                let fp_len = usize::from(take_u16(&mut pos)?);
                if fp_len > 64 {
                    return Err(SakError::new(
                        SakErrorCode::EAuthFailed,
                        "Recipient fingerprint exceeds bounds.",
                    ));
                }
                let fingerprint =
                    String::from_utf8(take(&mut pos, fp_len)?.to_vec()).map_err(|_| {
                        SakError::new(
                            SakErrorCode::EAuthFailed,
                            "Invalid UTF-8 in recipient fingerprint.",
                        )
                    })?;
                let kem_ciphertext = take(&mut pos, MLKEM1024_CT_LEN)?.to_vec();
                let wrapped_cek = take(&mut pos, WRAPPED_KEY_LEN)?.to_vec();
                slots.push(ContainerRecipientSlot::Kem {
                    label,
                    opaque,
                    fingerprint,
                    envelope: RecipientKemEnvelope {
                        kem_ciphertext,
                        wrapped_cek,
                    },
                });
            }
            0x02 => {
                let salt_len = usize::from(take_u16(&mut pos)?);
                if !(8..=64).contains(&salt_len) {
                    return Err(SakError::new(
                        SakErrorCode::EAuthFailed,
                        "Invalid Argon2id salt length in container.",
                    ));
                }
                let salt = take(&mut pos, salt_len)?.to_vec();
                let m_cost_kib = take_u32(&mut pos)?;
                let t_cost = take_u32(&mut pos)?;
                let p_cost = take_u32(&mut pos)?;
                let wrapped_slice = take(&mut pos, WRAPPED_KEY_LEN)?;
                let mut wrapped_cek = [0u8; WRAPPED_KEY_LEN];
                wrapped_cek.copy_from_slice(wrapped_slice);
                slots.push(ContainerRecipientSlot::Password {
                    salt,
                    argon_params: ArgonParamsSpec {
                        m_cost_kib,
                        t_cost,
                        p_cost,
                    },
                    wrapped_cek,
                });
            }
            _ => {
                return Err(SakError::new(
                    SakErrorCode::EAuthFailed,
                    "Unknown recipient slot kind in container.",
                ));
            }
        }
    }

    if pos != raw.len() {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Trailing unparsed bytes in recipient section.",
        ));
    }

    Ok(slots)
}

fn canonical_container_sig_digest(
    outer_header: &[u8; OUTER_HEADER_LEN],
    recipients_raw: &[u8],
    manifest_raw: &[u8],
    integrity_raw: &[u8; INTEGRITY_SECTION_LEN],
    padding_len: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SAKRYPT/PQ1/CONTAINER-SIG-V1");
    h.update(outer_header);
    h.update(recipients_raw);
    h.update(manifest_raw);
    h.update(integrity_raw);
    h.update(padding_len.to_be_bytes());
    h.finalize().into()
}

fn build_outer_header(
    flags: u16,
    chunk_size_mib: u8,
    package_nonce: &[u8; 16],
    section_count: u32,
) -> [u8; OUTER_HEADER_LEN] {
    let mut hdr = [0u8; OUTER_HEADER_LEN];
    hdr[0..7].copy_from_slice(MAGIC);
    hdr[7..9].copy_from_slice(&FORMAT_VERSION.to_be_bytes());
    hdr[9..13].copy_from_slice(PROFILE_BYTES);
    hdr[13..15].copy_from_slice(&flags.to_be_bytes());
    hdr[15] = chunk_size_mib;
    hdr[16..32].copy_from_slice(package_nonce);
    hdr[32..36].copy_from_slice(&section_count.to_be_bytes());
    hdr
}

/// Validates and parses a `.sak` v1 container file without loading Section 04 payload into memory.
///
/// Hardened against hostile/fuzzed inputs: zero panics, checked `u64` offsets, no unbounded allocations.
///
/// # Errors
///
/// Returns typed [`SakError`] on malformed, truncated, or unsupported containers.
pub fn parse_container_file(path: &Path) -> SakResult<ParsedContainer> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    parse_container_reader(&mut f, file_len)
}

/// Validates and parses a `.sak` v1 container from any `Read + Seek` stream of known `total_len`.
///
/// # Errors
///
/// Returns [`SakError`] on malformed structure, version mismatch, or unsupported profile.
pub fn parse_container_reader<R: Read + Seek>(
    reader: &mut R,
    total_len: u64,
) -> SakResult<ParsedContainer> {
    if total_len < OUTER_HEADER_LEN as u64 {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "File is too small to be a valid .sak container.",
        ));
    }

    let mut outer = [0u8; OUTER_HEADER_LEN];
    reader.read_exact(&mut outer)?;

    if &outer[0..7] != MAGIC {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Invalid .sak container magic header.",
        ));
    }
    let version = u16::from_be_bytes([outer[7], outer[8]]);
    if version != FORMAT_VERSION {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            format!("Unsupported .sak container version {version} (no silent downgrade allowed)."),
        ));
    }
    if &outer[9..13] != PROFILE_BYTES {
        return Err(SakError::new(
            SakErrorCode::EProfileUnsupported,
            "Unsupported cryptographic profile in .sak container (no silent downgrade allowed).",
        ));
    }

    let flags = u16::from_be_bytes([outer[13], outer[14]]);
    if flags & !KNOWN_FLAGS_MASK != 0 {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Unsupported flags set in .sak container header.",
        ));
    }

    let chunk_size_mib = outer[15];
    let _ = validate_chunk_size_mib(u32::from(chunk_size_mib))?;

    let mut package_nonce = [0u8; 16];
    package_nonce.copy_from_slice(&outer[16..32]);

    let section_count = u32::from_be_bytes([outer[32], outer[33], outer[34], outer[35]]);
    if !(4..=6).contains(&section_count) {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Invalid section count in .sak header.",
        ));
    }
    if outer[36..48] != [0u8; 12] {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Non-zero reserved header bytes in .sak container.",
        ));
    }

    let table_bytes_len = u64::from(section_count) * (SECTION_ENTRY_LEN as u64);
    let data_start = (OUTER_HEADER_LEN as u64)
        .checked_add(table_bytes_len)
        .ok_or_else(|| SakError::new(SakErrorCode::EFormatVersion, "Header size overflow."))?;
    if total_len < data_start {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Truncated .sak section table.",
        ));
    }

    let mut table_buf = vec![0u8; table_bytes_len as usize];
    reader.read_exact(&mut table_buf)?;

    let mut seen_types: HashSet<u32> = HashSet::new();
    let mut sections = Vec::with_capacity(section_count as usize);
    let mut expected_cursor = data_start;

    for chunk in table_buf.as_chunks::<SECTION_ENTRY_LEN>().0 {
        let sec_type = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let offset = u64::from_be_bytes([
            chunk[4], chunk[5], chunk[6], chunk[7], chunk[8], chunk[9], chunk[10], chunk[11],
        ]);
        let length = u64::from_be_bytes([
            chunk[12], chunk[13], chunk[14], chunk[15], chunk[16], chunk[17], chunk[18], chunk[19],
        ]);

        if !seen_types.insert(sec_type) {
            return Err(SakError::new(
                SakErrorCode::EFormatVersion,
                "Duplicate section entry in .sak container.",
            ));
        }
        if offset != expected_cursor {
            return Err(SakError::new(
                SakErrorCode::EFormatVersion,
                "Section offset mismatch or overlapping/gapped section layout.",
            ));
        }
        let end = offset.checked_add(length).ok_or_else(|| {
            SakError::new(SakErrorCode::EFormatVersion, "Section length overflow.")
        })?;
        if end > total_len {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Section extends past end of truncated .sak file.",
            ));
        }
        if sec_type != SECTION_PAYLOAD
            && sec_type != SECTION_PADDING
            && length > MAX_METADATA_SECTION_BYTES
        {
            return Err(SakError::new(
                SakErrorCode::EFormatVersion,
                "Metadata section exceeds safe 16 MiB bound.",
            ));
        }
        expected_cursor = end;
        sections.push((sec_type, offset, length));
    }

    if expected_cursor != total_len {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Unexpected trailing bytes past last section in .sak container.",
        ));
    }

    let find_sec = |t: u32| sections.iter().find(|s| s.0 == t).copied();
    let (_, rec_off, rec_len) = find_sec(SECTION_RECIPIENTS).ok_or_else(|| {
        SakError::new(SakErrorCode::EFormatVersion, "Missing recipients section.")
    })?;
    let (_, man_off, man_len) = find_sec(SECTION_MANIFEST)
        .ok_or_else(|| SakError::new(SakErrorCode::EFormatVersion, "Missing manifest section."))?;
    let (_, pay_off, pay_len) = find_sec(SECTION_PAYLOAD)
        .ok_or_else(|| SakError::new(SakErrorCode::EFormatVersion, "Missing payload section."))?;
    let (_, int_off, int_len) = find_sec(SECTION_INTEGRITY)
        .ok_or_else(|| SakError::new(SakErrorCode::EFormatVersion, "Missing integrity section."))?;

    if int_len != INTEGRITY_SECTION_LEN as u64 {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Invalid integrity section length.",
        ));
    }

    let has_sig = flags & FLAG_SIGNED != 0;
    let sig_sec = find_sec(SECTION_SIGNATURE);
    if has_sig != sig_sec.is_some() {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Signature flag mismatches presence of signature section.",
        ));
    }

    let has_pad = flags & FLAG_PADDED != 0;
    let pad_sec = find_sec(SECTION_PADDING);
    if has_pad != pad_sec.is_some() {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Padding flag mismatches presence of padding section.",
        ));
    }
    let padding_len = pad_sec.map_or(0, |s| s.2);

    // Read recipients
    reader.seek(SeekFrom::Start(rec_off))?;
    let mut recipients_raw = vec![0u8; rec_len as usize];
    reader.read_exact(&mut recipients_raw)?;
    let slots = decode_recipients_section(&recipients_raw)?;

    // Read encrypted manifest
    reader.seek(SeekFrom::Start(man_off))?;
    let mut manifest_raw = vec![0u8; man_len as usize];
    reader.read_exact(&mut manifest_raw)?;

    // Read integrity section
    reader.seek(SeekFrom::Start(int_off))?;
    let mut integrity_raw = [0u8; INTEGRITY_SECTION_LEN];
    reader.read_exact(&mut integrity_raw)?;

    let mut payload_sha256 = [0u8; 32];
    let mut manifest_sha256 = [0u8; 32];
    payload_sha256.copy_from_slice(&integrity_raw[0..32]);
    manifest_sha256.copy_from_slice(&integrity_raw[32..64]);
    let regular_file_count = u64::from_be_bytes([
        integrity_raw[64],
        integrity_raw[65],
        integrity_raw[66],
        integrity_raw[67],
        integrity_raw[68],
        integrity_raw[69],
        integrity_raw[70],
        integrity_raw[71],
    ]);
    let recorded_pay_len = u64::from_be_bytes([
        integrity_raw[72],
        integrity_raw[73],
        integrity_raw[74],
        integrity_raw[75],
        integrity_raw[76],
        integrity_raw[77],
        integrity_raw[78],
        integrity_raw[79],
    ]);
    if recorded_pay_len != pay_len {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Payload section length mismatches integrity record.",
        ));
    }

    let signature = if let Some((_, sig_off, sig_len)) = sig_sec {
        if sig_len != SIGNATURE_SECTION_LEN as u64 {
            return Err(SakError::new(
                SakErrorCode::EFormatVersion,
                "Invalid signature section length.",
            ));
        }
        reader.seek(SeekFrom::Start(sig_off))?;
        let mut sig_buf = vec![0u8; SIGNATURE_SECTION_LEN];
        reader.read_exact(&mut sig_buf)?;
        let fp = String::from_utf8(sig_buf[0..64].to_vec()).map_err(|_| {
            SakError::new(
                SakErrorCode::EAuthFailed,
                "Invalid signer fingerprint UTF-8.",
            )
        })?;
        let vk = sig_buf[64..64 + MLDSA87_VK_LEN].to_vec();
        let sig = sig_buf[64 + MLDSA87_VK_LEN..].to_vec();
        Some((fp, vk, sig))
    } else {
        None
    };

    Ok(ParsedContainer {
        outer_header_bytes: outer,
        version,
        profile: "PQ1".to_string(),
        flags,
        chunk_size_mib,
        package_nonce,
        sections,
        recipients_raw,
        slots,
        manifest_raw,
        payload_range: (pay_off, pay_len),
        integrity_raw,
        payload_sha256,
        manifest_sha256,
        regular_file_count,
        padding_len,
        signature,
    })
}

/// Inspects a `.sak` package safely and auto-detects eligible local SAK IDs without unlocking keys.
///
/// # Errors
///
/// Returns [`SakError`] if container header parsing fails.
pub fn inspect_package(path: &Path, mgr: Option<&IdentityManager>) -> SakResult<PackageInspection> {
    let parsed = parse_container_file(path)?;
    let file_size_bytes = std::fs::metadata(path)?.len();
    let privacy_mode = parsed.flags & FLAG_PRIVACY_MODE != 0;
    let password_mode = parsed.flags & FLAG_PASSWORD_MODE != 0;
    let signed = parsed.flags & FLAG_SIGNED != 0;

    let local_identities = match mgr {
        Some(m) => m.list_identities(true)?,
        None => Vec::new(),
    };

    let mut hints = Vec::with_capacity(parsed.slots.len());
    for slot in &parsed.slots {
        match slot {
            ContainerRecipientSlot::Kem {
                label,
                opaque,
                fingerprint,
                ..
            } => {
                let mut matched_id: Option<String> = None;
                let mut matched_name: Option<String> = None;
                if *opaque {
                    for id in &local_identities {
                        if let Ok(derived) = hkdf_sha256_32(
                            Some(&parsed.package_nonce),
                            id.fingerprint.as_bytes(),
                            crate::kdf::INFO_OPAQUE_RECIPIENT_ID,
                        ) && hex::encode(&derived[..16]).eq_ignore_ascii_case(label)
                        {
                            matched_id = Some(id.id.clone());
                            matched_name = Some(id.name.clone());
                            break;
                        }
                    }
                } else if let Some(found) = local_identities
                    .iter()
                    .find(|id| id.fingerprint.eq_ignore_ascii_case(fingerprint))
                {
                    matched_id = Some(found.id.clone());
                    matched_name = Some(found.name.clone());
                }
                hints.push(RecipientHint {
                    label: if *opaque {
                        format!("Opaque recipient ({})", &label[..label.len().min(8)])
                    } else {
                        label.clone()
                    },
                    opaque: *opaque,
                    eligible_local_identity_id: matched_id,
                    eligible_local_identity_name: matched_name,
                });
            }
            ContainerRecipientSlot::Password { .. } => {
                hints.push(RecipientHint {
                    label: "Argon2id Passphrase".to_string(),
                    opaque: false,
                    eligible_local_identity_id: None,
                    eligible_local_identity_name: None,
                });
            }
        }
    }

    let mode = if password_mode {
        "password".to_string()
    } else if parsed.slots.len() == 1
        && hints
            .first()
            .is_some_and(|h| h.eligible_local_identity_id.is_some())
    {
        "personal".to_string()
    } else {
        "recipient".to_string()
    };

    Ok(PackageInspection {
        path: path.display().to_string(),
        format_version: parsed.version,
        profile: parsed.profile,
        mode,
        privacy_mode,
        signed,
        recipient_count: parsed.slots.len(),
        recipient_hints: hints,
        file_size_bytes,
        signer_fingerprint: parsed.signature.map(|(fp, _, _)| fp),
    })
}

/// Streams encryption of files/folders into `<output_path>.sak.tmp`, fsyncs, and atomically renames.
///
/// Emits throttled progress updates (<= 10 Hz) and respects `cancel_flag` at every chunk boundary.
///
/// # Errors
///
/// Returns [`SakError`] on validation, disk space, I/O, cancellation, or crypto errors.
pub fn encrypt_to_container<F>(
    params: &EncryptContainerParams,
    job_id: &str,
    cancel_flag: &Arc<AtomicBool>,
    mut on_progress: F,
) -> SakResult<(PathBuf, u64, Vec<String>)>
where
    F: FnMut(JobProgressSnapshot),
{
    let chunk_size = validate_chunk_size_mib(params.chunk_size_mib)?;
    let started = Instant::now();
    let mut last_emit = Instant::now() - std::time::Duration::from_secs(1);

    let emit_progress = |on_cb: &mut F,
                         phase: &str,
                         bytes_done: u64,
                         bytes_total: u64,
                         files_done: usize,
                         files_total: usize,
                         current_file: Option<String>,
                         warnings: &[String]| {
        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        let speed = (bytes_done as f64) / elapsed;
        let rem = bytes_total.saturating_sub(bytes_done);
        let eta_ms = if speed > 1.0 {
            ((rem as f64 / speed) * 1000.0) as u64
        } else {
            0
        };
        on_cb(JobProgressSnapshot {
            job_id: job_id.to_string(),
            kind: "encrypt".to_string(),
            phase: phase.to_string(),
            bytes_done,
            bytes_total,
            files_done,
            files_total,
            current_file,
            speed_bps: speed,
            eta_ms,
            error_message: None,
            warnings: warnings.to_vec(),
            signature_outcome: None,
            signer_display_name: None,
            signer_fingerprint: None,
            output_path: Some(params.output_path.display().to_string()),
        });
    };

    emit_progress(&mut on_progress, "preparing", 0, 0, 0, 0, None, &[]);
    let CollectedInputs {
        entries: items,
        total_bytes: total_plaintext_bytes,
        warnings,
    } = collect_inputs(&params.input_paths)?;

    // Disk space pre-check: payload + chunk overhead + padding estimate
    let est_overhead = ((items.len() as u64) + (total_plaintext_bytes / chunk_size as u64) + 8)
        * (STREAM_HEADER_LEN as u64 + STREAM_ABYTES as u64)
        + 64 * 1024;
    check_disk_space(
        &params.output_path,
        total_plaintext_bytes.saturating_add(est_overhead),
    )?;

    if cancel_flag.load(Ordering::Relaxed) {
        return Err(SakError::new(
            SakErrorCode::ECancelled,
            "Encryption cancelled before starting.",
        ));
    }

    emit_progress(
        &mut on_progress,
        "deriving_keys",
        0,
        total_plaintext_bytes,
        0,
        items.len(),
        None,
        &warnings,
    );

    let cek = random_256()?;
    let mut package_nonce = [0u8; 16];
    fill_os_random(&mut package_nonce)?;

    let mut flags: u16 = 0;
    if params.privacy_mode {
        flags |= FLAG_PRIVACY_MODE;
    }
    if params.signer.is_some() {
        flags |= FLAG_SIGNED;
    }
    if params.mode == "password" {
        flags |= FLAG_PASSWORD_MODE;
    }
    if params.padding_bucket != PrivacyPaddingBucket::None {
        flags |= FLAG_PADDED;
    }

    // Build Section 02 slots
    let mut slots = Vec::new();
    if params.mode == "password" {
        let pwd = params
            .password
            .as_ref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| {
                SakError::new(
                    SakErrorCode::EInvalidInput,
                    "Passphrase is required for password mode.",
                )
            })?;
        let mut salt = [0u8; ARGON2_SALT_LEN];
        fill_os_random(&mut salt)?;
        let argon_params = params.argon_preset.params();
        let base = derive_argon2id_key(pwd.as_bytes(), &salt, argon_params)?;
        let kek = hkdf_sha256_32(Some(&package_nonce), &base[..], INFO_PW_KEK)?;
        let wrapped_cek = wrap_cek(&kek, &cek)?;
        slots.push(ContainerRecipientSlot::Password {
            salt: salt.to_vec(),
            argon_params,
            wrapped_cek,
        });
    } else {
        let mut all_targets: Vec<(String, PublicBundle)> = Vec::new();
        if let Some((self_name, self_bundle)) = &params.self_identity {
            all_targets.push((self_name.clone(), self_bundle.clone()));
        }
        for (name, b) in &params.recipients {
            let fp = b.fingerprint_hex()?;
            let already = all_targets
                .iter()
                .any(|(_, existing)| existing.fingerprint_hex().is_ok_and(|efp| efp == fp));
            if !already {
                all_targets.push((name.clone(), b.clone()));
            }
        }
        if all_targets.is_empty() {
            return Err(SakError::new(
                SakErrorCode::EInvalidInput,
                "Select at least one recipient or local identity.",
            ));
        }

        for (label_name, bundle) in all_targets {
            let fp = bundle.fingerprint_hex()?;
            let envelope = kem_encapsulate_and_wrap(&bundle.kem_ek_bytes, &cek, &package_nonce)?;
            let (label, fingerprint) = if params.privacy_mode {
                let tok = bundle.opaque_recipient_token(&package_nonce)?;
                (hex::encode(tok), String::new())
            } else {
                (label_name, fp)
            };
            slots.push(ContainerRecipientSlot::Kem {
                label,
                opaque: params.privacy_mode,
                fingerprint,
                envelope,
            });
        }
    }

    let recipients_raw = encode_recipients_section(&slots)?;

    // Build & encrypt Section 03 Manifest
    let manifest = EncryptedManifest {
        entries: items.iter().map(|(_, m)| m.clone()).collect(),
        total_plaintext_bytes,
    };
    let manifest_json = serde_json::to_vec(&manifest)
        .map_err(|_| SakError::new(SakErrorCode::EInternal, "Manifest serialization failed."))?;
    let mut deflater = DeflateEncoder::new(Vec::new(), Compression::default());
    deflater.write_all(&manifest_json)?;
    let manifest_compressed = deflater.finish()?;

    let mut manifest_aad = Vec::with_capacity(24);
    manifest_aad.extend_from_slice(&package_nonce);
    manifest_aad.extend_from_slice(b"MANIFEST");

    let (mut man_push, man_hdr) = SecretStreamPush::init(&cek);
    let mut man_ct = vec![0u8; manifest_compressed.len() + STREAM_ABYTES];
    let man_ct_len =
        man_push.push_into(&manifest_compressed, &mut man_ct, Some(&manifest_aad), true)?;

    let mut manifest_raw = Vec::with_capacity(STREAM_HEADER_LEN + 4 + man_ct_len);
    manifest_raw.extend_from_slice(&man_hdr);
    manifest_raw.extend_from_slice(&(man_ct_len as u32).to_le_bytes());
    manifest_raw.extend_from_slice(&man_ct[..man_ct_len]);
    let manifest_sha256: [u8; 32] = crate::kdf::sha256(&manifest_raw);

    // Prepare crash-safe temp path (`<name>.sak.tmp`)
    if let Some(parent) = params.output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = if params.output_path.extension().and_then(|e| e.to_str()) == Some("sak") {
        PathBuf::from(format!("{}.tmp", params.output_path.display()))
    } else {
        PathBuf::from(format!("{}.sak.tmp", params.output_path.display()))
    };
    let _ = std::fs::remove_file(&tmp_path);

    let section_count: u32 = 4
        + u32::from(params.padding_bucket != PrivacyPaddingBucket::None)
        + u32::from(params.signer.is_some());

    let outer_header = build_outer_header(
        flags,
        params.chunk_size_mib as u8,
        &package_nonce,
        section_count,
    );
    let table_offset = OUTER_HEADER_LEN as u64;
    let data_start = table_offset + (u64::from(section_count) * SECTION_ENTRY_LEN as u64);

    let res = (|| -> SakResult<()> {
        let mut out_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;

        // Write placeholder outer header + section table (patched once offsets are exact)
        out_file.write_all(&outer_header)?;
        let placeholder_table = vec![0u8; (section_count as usize) * SECTION_ENTRY_LEN];
        out_file.write_all(&placeholder_table)?;

        let rec_off = data_start;
        out_file.write_all(&recipients_raw)?;

        let man_off = rec_off + recipients_raw.len() as u64;
        out_file.write_all(&manifest_raw)?;

        let pay_off = man_off + manifest_raw.len() as u64;

        // Stream Section 04 directly in bounded chunks using 4 MiB BufWriter
        let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, out_file);
        let mut payload_hasher = Sha256::new();
        let mut payload_len: u64 = 0;

        let mut pt_curr = vec![0u8; chunk_size];
        let mut pt_next = vec![0u8; chunk_size];
        let mut ct_buf = vec![0u8; chunk_size + STREAM_ABYTES];

        let mut bytes_done = 0u64;
        let mut regular_idx = 0u64;
        let total_entries = items.len();

        for (entry_idx, (src_opt, entry)) in items.iter().enumerate() {
            if entry.is_dir {
                continue;
            }
            let src_path = src_opt.as_ref().ok_or_else(|| {
                SakError::new(SakErrorCode::EInternal, "Missing regular file source.")
            })?;

            let mut file_aad = [0u8; 24];
            file_aad[..16].copy_from_slice(&package_nonce);
            file_aad[16..24].copy_from_slice(&regular_idx.to_be_bytes());
            regular_idx += 1;

            let (mut push, hdr) = SecretStreamPush::init(&cek);
            writer.write_all(&hdr)?;
            payload_hasher.update(hdr);
            payload_len += hdr.len() as u64;

            let mut in_file = File::open(src_path)?;
            let mut curr_len = read_chunk_exact(&mut in_file, &mut pt_curr)?;

            if curr_len == 0 {
                let ct_len = push.push_into(&[], &mut ct_buf, Some(&file_aad), true)?;
                let len_le = (ct_len as u32).to_le_bytes();
                writer.write_all(&len_le)?;
                writer.write_all(&ct_buf[..ct_len])?;
                payload_hasher.update(len_le);
                payload_hasher.update(&ct_buf[..ct_len]);
                payload_len += 4 + ct_len as u64;
            } else {
                loop {
                    if cancel_flag.load(Ordering::Relaxed) {
                        return Err(SakError::new(
                            SakErrorCode::ECancelled,
                            "Encryption cancelled by user.",
                        ));
                    }
                    let next_len = read_chunk_exact(&mut in_file, &mut pt_next)?;
                    let is_final = next_len == 0;
                    let ct_len = push.push_into(
                        &pt_curr[..curr_len],
                        &mut ct_buf,
                        Some(&file_aad),
                        is_final,
                    )?;
                    let len_le = (ct_len as u32).to_le_bytes();
                    writer.write_all(&len_le)?;
                    writer.write_all(&ct_buf[..ct_len])?;
                    payload_hasher.update(len_le);
                    payload_hasher.update(&ct_buf[..ct_len]);
                    payload_len += 4 + ct_len as u64;

                    bytes_done = bytes_done.saturating_add(curr_len as u64);
                    if last_emit.elapsed().as_millis() >= 100 {
                        last_emit = Instant::now();
                        let display_file = if params.privacy_mode {
                            None
                        } else {
                            Some(entry.relative_path.clone())
                        };
                        emit_progress(
                            &mut on_progress,
                            "encrypting",
                            bytes_done,
                            total_plaintext_bytes,
                            entry_idx,
                            total_entries,
                            display_file,
                            &warnings,
                        );
                    }

                    if is_final {
                        break;
                    }
                    std::mem::swap(&mut pt_curr, &mut pt_next);
                    curr_len = next_len;
                }
            }
        }

        let payload_sha256: [u8; 32] = payload_hasher.finalize().into();

        // Section 05 Integrity
        let int_off = pay_off + payload_len;
        let mut integrity_raw = [0u8; INTEGRITY_SECTION_LEN];
        integrity_raw[0..32].copy_from_slice(&payload_sha256);
        integrity_raw[32..64].copy_from_slice(&manifest_sha256);
        integrity_raw[64..72].copy_from_slice(&regular_idx.to_be_bytes());
        integrity_raw[72..80].copy_from_slice(&payload_len.to_be_bytes());
        writer.write_all(&integrity_raw)?;

        let mut cursor_off = int_off + INTEGRITY_SECTION_LEN as u64;

        let mut table_entries: Vec<(u32, u64, u64)> = vec![
            (SECTION_RECIPIENTS, rec_off, recipients_raw.len() as u64),
            (SECTION_MANIFEST, man_off, manifest_raw.len() as u64),
            (SECTION_PAYLOAD, pay_off, payload_len),
            (SECTION_INTEGRITY, int_off, INTEGRITY_SECTION_LEN as u64),
        ];

        // Optional Section 06 Padding
        let sig_extra = if params.signer.is_some() {
            SIGNATURE_SECTION_LEN as u64
        } else {
            0
        };
        let pre_pad_total = cursor_off + sig_extra;
        let pad_len = params.padding_bucket.padding_for_size(pre_pad_total);
        if params.padding_bucket != PrivacyPaddingBucket::None {
            let pad_off = cursor_off;
            let mut remaining = pad_len;
            let mut pad_chunk = vec![0u8; 64 * 1024];
            fill_os_random(&mut pad_chunk)?;
            while remaining > 0 {
                let write_now =
                    usize::try_from(remaining.min(pad_chunk.len() as u64)).unwrap_or(64 * 1024);
                writer.write_all(&pad_chunk[..write_now])?;
                remaining -= write_now as u64;
            }
            table_entries.push((SECTION_PADDING, pad_off, pad_len));
            cursor_off += pad_len;
        }

        // Optional Section 07 Signature
        if let Some((signer_seeds, signer_fp)) = &params.signer {
            emit_progress(
                &mut on_progress,
                "finalizing",
                total_plaintext_bytes,
                total_plaintext_bytes,
                total_entries,
                total_entries,
                None,
                &warnings,
            );
            let sig_off = cursor_off;
            let digest = canonical_container_sig_digest(
                &outer_header,
                &recipients_raw,
                &manifest_raw,
                &integrity_raw,
                pad_len,
            );
            let sig_bytes = sign_mldsa87(&signer_seeds.dsa_seed, PQ1_SIG_CONTEXT, &digest)?;
            let pub_bundle = signer_seeds.public_bundle()?;

            let fp_bytes = signer_fp.as_bytes();
            if fp_bytes.len() != 64 {
                return Err(SakError::new(
                    SakErrorCode::EInvalidInput,
                    "Signer fingerprint must be 64 hex chars.",
                ));
            }
            writer.write_all(fp_bytes)?;
            writer.write_all(&pub_bundle.dsa_vk_bytes)?;
            writer.write_all(&sig_bytes)?;
            table_entries.push((SECTION_SIGNATURE, sig_off, SIGNATURE_SECTION_LEN as u64));
        }

        writer.flush()?;
        let mut out_file = writer.into_inner().map_err(|_| {
            SakError::new(SakErrorCode::EIo, "Failed to flush encrypted container.")
        })?;

        // Patch exact Section Table offsets and fsync
        out_file.seek(SeekFrom::Start(table_offset))?;
        for (st, off, len) in &table_entries {
            out_file.write_all(&st.to_be_bytes())?;
            out_file.write_all(&off.to_be_bytes())?;
            out_file.write_all(&len.to_be_bytes())?;
        }
        out_file.sync_all()?;
        Ok(())
    })();

    match res {
        Ok(()) => {
            if params.output_path.exists() {
                std::fs::remove_file(&params.output_path)?;
            }
            std::fs::rename(&tmp_path, &params.output_path)?;
            emit_progress(
                &mut on_progress,
                "completed",
                total_plaintext_bytes,
                total_plaintext_bytes,
                items.len(),
                items.len(),
                None,
                &warnings,
            );
            let final_len = std::fs::metadata(&params.output_path)?.len();
            Ok((params.output_path.clone(), final_len, warnings))
        }
        Err(err) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

fn sanitize_relative_path(rel: &str) -> SakResult<PathBuf> {
    let normalized = rel.replace('\\', "/");
    let p = Path::new(&normalized);
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains(':') || s == "." || s == ".." {
                    return Err(SakError::new(
                        SakErrorCode::EAuthFailed,
                        "Manifest contains unsafe path segment.",
                    ));
                }
                clean.push(seg);
            }
            Component::CurDir => {}
            _ => {
                return Err(SakError::new(
                    SakErrorCode::EAuthFailed,
                    "Manifest contains illegal absolute or parent path traversal.",
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Manifest contains empty relative path.",
        ));
    }
    Ok(clean)
}

fn resolve_collision_path(dest: &Path) -> PathBuf {
    if !dest.exists() {
        return dest.to_path_buf();
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let stem = dest
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("restored");
    let ext = dest.extension().and_then(|e| e.to_str());
    for n in 1..10_000u32 {
        let candidate_name = match ext {
            Some(e) => format!("{stem} ({n}).{e}"),
            None => format!("{stem} ({n})"),
        };
        let candidate = parent.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }
    parent.join(format!("{stem}-{}", std::process::id()))
}

fn best_effort_wipe_dir(dir: &Path) {
    if !dir.exists() {
        return;
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                best_effort_wipe_dir(&p);
            } else if p.is_file() {
                if let Ok(len) = std::fs::metadata(&p).map(|m| m.len())
                    && len <= 16 * 1024 * 1024
                {
                    let zeros = vec![0u8; len as usize];
                    let _ = std::fs::write(&p, &zeros);
                }
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Streams, verifies, authenticates, and atomically restores a `.sak` v1 container (§7.4, §8.6).
///
/// Guarantees **zero unauthenticated plaintext exposure**: all chunks, `TAG_FINAL` markers,
/// manifest SHA-256, payload SHA-256, and per-file SHA-256 digests verify inside an isolated
/// `.tmp` folder before atomic move to `output_dir`.
///
/// # Errors
///
/// Returns [`SakError`] on auth failure, wrong key, tampering, truncation, disk space, or cancellation.
pub fn decrypt_container<F>(
    params: &DecryptContainerParams,
    mgr: Option<&IdentityManager>,
    job_id: &str,
    cancel_flag: &Arc<AtomicBool>,
    mut on_progress: F,
) -> SakResult<DecryptOutcome>
where
    F: FnMut(JobProgressSnapshot),
{
    let started = Instant::now();
    let mut last_emit = Instant::now() - std::time::Duration::from_secs(1);

    let parsed = parse_container_file(&params.package_path)?;
    let chunk_size = validate_chunk_size_mib(u32::from(parsed.chunk_size_mib))?;
    let (pay_off, pay_len) = parsed.payload_range;

    // 1. Verify manifest digest + streaming payload SHA-256 + optional ML-DSA-87 signature
    let actual_man_sha = crate::kdf::sha256(&parsed.manifest_raw);
    if !constant_time_eq(&actual_man_sha, &parsed.manifest_sha256) {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Manifest integrity check failed (package corrupted or tampered).",
        ));
    }

    let mut f = File::open(&params.package_path)?;
    f.seek(SeekFrom::Start(pay_off))?;
    let mut payload_hasher = Sha256::new();
    let mut rem_pay = pay_len;
    let mut hash_buf = vec![0u8; 1024 * 1024];
    while rem_pay > 0 {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(SakError::new(
                SakErrorCode::ECancelled,
                "Decryption cancelled by user.",
            ));
        }
        let want = usize::try_from(rem_pay.min(hash_buf.len() as u64)).unwrap_or(1024 * 1024);
        f.read_exact(&mut hash_buf[..want])?;
        payload_hasher.update(&hash_buf[..want]);
        rem_pay -= want as u64;
    }
    let actual_pay_sha: [u8; 32] = payload_hasher.finalize().into();
    if !constant_time_eq(&actual_pay_sha, &parsed.payload_sha256) {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Payload digest mismatch (encrypted package is corrupted or tampered).",
        ));
    }

    let mut sig_outcome = SignatureOutcome::Unsigned;
    let mut signer_fp_out: Option<String> = None;
    let mut signer_name_out: Option<String> = None;
    if let Some((fp, vk, sig)) = &parsed.signature {
        signer_fp_out = Some(fp.clone());
        let canonical = canonical_container_sig_digest(
            &parsed.outer_header_bytes,
            &parsed.recipients_raw,
            &parsed.manifest_raw,
            &parsed.integrity_raw,
            parsed.padding_len,
        );
        let math_ok = verify_mldsa87(vk, PQ1_SIG_CONTEXT, &canonical, sig)?;
        if !math_ok {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Embedded ML-DSA-87 digital signature is INVALID — header or payload was tampered.",
            ));
        }
        // Resolve signer identity trust state (§8.7)
        if let Some(m) = mgr {
            let own = m.list_identities(true)?;
            if let Some(own_match) = own.iter().find(|i| i.fingerprint.eq_ignore_ascii_case(fp)) {
                sig_outcome = SignatureOutcome::ValidVerified;
                signer_name_out = Some(format!("{} (You)", own_match.name));
            } else {
                let contacts = m.list_contacts()?;
                if let Some(cnt) = contacts
                    .iter()
                    .find(|c| c.fingerprint.eq_ignore_ascii_case(fp))
                {
                    signer_name_out = Some(cnt.name.clone());
                    sig_outcome = if cnt.trust_state == "verified" {
                        SignatureOutcome::ValidVerified
                    } else {
                        SignatureOutcome::ValidUnverified
                    };
                } else {
                    sig_outcome = SignatureOutcome::ValidUnverified;
                }
            }
        } else {
            sig_outcome = SignatureOutcome::ValidUnverified;
        }
    }

    // 2. Unwrap CEK
    let mut recovered_cek: Option<Zeroizing<[u8; 32]>> = None;
    let is_pw_mode = parsed.flags & FLAG_PASSWORD_MODE != 0;
    if is_pw_mode {
        let pwd = params
            .password
            .as_ref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| {
                SakError::new(
                    SakErrorCode::EAuthFailed,
                    "This package requires a passphrase to unlock.",
                )
            })?;
        for slot in &parsed.slots {
            if let ContainerRecipientSlot::Password {
                salt,
                argon_params,
                wrapped_cek,
            } = slot
            {
                let base = derive_argon2id_key(pwd.as_bytes(), salt, *argon_params)?;
                let kek = hkdf_sha256_32(Some(&parsed.package_nonce), &base[..], INFO_PW_KEK)?;
                if let Ok(cek) = unwrap_cek(&kek, wrapped_cek) {
                    recovered_cek = Some(cek);
                    break;
                }
            }
        }
        if recovered_cek.is_none() {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Incorrect passphrase for this encrypted package.",
            ));
        }
    } else {
        let id_seeds = params.identity.as_ref().ok_or_else(|| {
            SakError::new(
                SakErrorCode::EKeyIneligible,
                "Select an eligible local SAK ID to decrypt this package.",
            )
        })?;
        for slot in &parsed.slots {
            if let ContainerRecipientSlot::Kem { envelope, .. } = slot
                && let Ok(cek) =
                    kem_decapsulate_and_unwrap(&id_seeds.kem_seed, envelope, &parsed.package_nonce)
            {
                recovered_cek = Some(cek);
                break;
            }
        }
        if recovered_cek.is_none() {
            return Err(SakError::new(
                SakErrorCode::EKeyIneligible,
                "Your selected SAK ID is not an authorized recipient for this package.",
            ));
        }
    }
    let cek = recovered_cek.ok_or_else(|| {
        SakError::new(
            SakErrorCode::EKeyIneligible,
            "Unable to recover decryption key.",
        )
    })?;

    // 3. Decrypt Section 03 Manifest
    if parsed.manifest_raw.len() < STREAM_HEADER_LEN + 4 + STREAM_ABYTES {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Truncated manifest stream.",
        ));
    }
    let mut man_hdr = [0u8; STREAM_HEADER_LEN];
    man_hdr.copy_from_slice(&parsed.manifest_raw[..STREAM_HEADER_LEN]);
    let man_ct_len = u32::from_le_bytes([
        parsed.manifest_raw[STREAM_HEADER_LEN],
        parsed.manifest_raw[STREAM_HEADER_LEN + 1],
        parsed.manifest_raw[STREAM_HEADER_LEN + 2],
        parsed.manifest_raw[STREAM_HEADER_LEN + 3],
    ]) as usize;
    let man_ct_slice = parsed
        .manifest_raw
        .get(STREAM_HEADER_LEN + 4..STREAM_HEADER_LEN + 4 + man_ct_len)
        .ok_or_else(|| {
            SakError::new(SakErrorCode::EAuthFailed, "Manifest frame length mismatch.")
        })?;
    if STREAM_HEADER_LEN + 4 + man_ct_len != parsed.manifest_raw.len() {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Trailing bytes in manifest stream.",
        ));
    }
    let mut manifest_aad = Vec::with_capacity(24);
    manifest_aad.extend_from_slice(&parsed.package_nonce);
    manifest_aad.extend_from_slice(b"MANIFEST");

    let mut man_pull = SecretStreamPull::init(&man_hdr, &cek);
    let mut man_comp = vec![0u8; man_ct_len];
    let (man_comp_len, man_final) =
        man_pull.pull_into(man_ct_slice, &mut man_comp, Some(&manifest_aad))?;
    if !man_final {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Manifest stream lacked final authentication tag.",
        ));
    }
    let mut decoder = DeflateDecoder::new(&man_comp[..man_comp_len]);
    let mut bounded = (&mut decoder).take((MAX_MANIFEST_DECOMPRESSED_BYTES + 1) as u64);
    let mut manifest_json = Vec::new();
    bounded.read_to_end(&mut manifest_json)?;
    if manifest_json.len() > MAX_MANIFEST_DECOMPRESSED_BYTES {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Decompressed manifest exceeds safe 32 MiB limit.",
        ));
    }
    let manifest: EncryptedManifest = serde_json::from_slice(&manifest_json).map_err(|_| {
        SakError::new(
            SakErrorCode::EAuthFailed,
            "Invalid decrypted manifest JSON.",
        )
    })?;

    // Validate all paths & disk space before writing anything
    let mut safe_paths = Vec::with_capacity(manifest.entries.len());
    let mut regular_count = 0u64;
    for entry in &manifest.entries {
        safe_paths.push(sanitize_relative_path(&entry.relative_path)?);
        if !entry.is_dir {
            regular_count += 1;
        }
    }
    if regular_count != parsed.regular_file_count {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Manifest file count mismatches integrity section.",
        ));
    }

    std::fs::create_dir_all(&params.output_dir)?;
    check_disk_space(&params.output_dir, manifest.total_plaintext_bytes)?;

    // 4. Decrypt payload into isolated temp staging directory inside output_dir (guarantees O(1) atomic rename + zero pre-auth exposure)
    let mut nonce_tag = [0u8; 6];
    let _ = fill_os_random(&mut nonce_tag);
    let staging_dir = params.output_dir.join(format!(
        ".sakrypt-decrypt-{}-{}.tmp",
        std::process::id(),
        hex::encode(nonce_tag)
    ));
    std::fs::create_dir_all(&staging_dir)?;

    let decrypt_res = (|| -> SakResult<usize> {
        f.seek(SeekFrom::Start(pay_off))?;
        let payload_end = pay_off + pay_len;
        let max_ct_len = chunk_size + STREAM_ABYTES;
        let mut ct_buf = vec![0u8; max_ct_len];
        let mut pt_buf = vec![0u8; chunk_size];

        let mut bytes_done = 0u64;
        let mut reg_idx = 0u64;
        let mut files_restored = 0usize;

        for (idx, entry) in manifest.entries.iter().enumerate() {
            let staged_target = staging_dir.join(&safe_paths[idx]);
            if entry.is_dir {
                std::fs::create_dir_all(&staged_target)?;
                continue;
            }
            if let Some(parent) = staged_target.parent() {
                std::fs::create_dir_all(parent)?;
            }

            let mut file_aad = [0u8; 24];
            file_aad[..16].copy_from_slice(&parsed.package_nonce);
            file_aad[16..24].copy_from_slice(&reg_idx.to_be_bytes());
            reg_idx += 1;

            let mut hdr = [0u8; STREAM_HEADER_LEN];
            if read_chunk_exact(&mut f, &mut hdr)? != STREAM_HEADER_LEN {
                return Err(SakError::new(
                    SakErrorCode::EAuthFailed,
                    "Truncated file stream header inside payload.",
                ));
            }

            let mut pull = SecretStreamPull::init(&hdr, &cek);
            let out_f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&staged_target)?;
            let mut writer = BufWriter::with_capacity(1024 * 1024, out_f);
            let mut file_hasher = Sha256::new();
            let mut file_bytes = 0u64;

            loop {
                if cancel_flag.load(Ordering::Relaxed) {
                    return Err(SakError::new(
                        SakErrorCode::ECancelled,
                        "Decryption cancelled by user.",
                    ));
                }
                let mut len_bytes = [0u8; 4];
                if read_chunk_exact(&mut f, &mut len_bytes)? != 4 {
                    return Err(SakError::new(
                        SakErrorCode::EAuthFailed,
                        "Truncated chunk frame length inside encrypted payload.",
                    ));
                }
                let ct_len = u32::from_le_bytes(len_bytes) as usize;
                if ct_len < STREAM_ABYTES || ct_len > max_ct_len {
                    return Err(SakError::new(
                        SakErrorCode::EAuthFailed,
                        "Encrypted chunk size out of bounds.",
                    ));
                }
                if read_chunk_exact(&mut f, &mut ct_buf[..ct_len])? != ct_len {
                    return Err(SakError::new(
                        SakErrorCode::EAuthFailed,
                        "Unexpected EOF inside encrypted chunk.",
                    ));
                }
                let (pt_len, is_final) =
                    pull.pull_into(&ct_buf[..ct_len], &mut pt_buf, Some(&file_aad))?;
                if pt_len > 0 {
                    writer.write_all(&pt_buf[..pt_len])?;
                    file_hasher.update(&pt_buf[..pt_len]);
                    file_bytes += pt_len as u64;
                    bytes_done += pt_len as u64;
                }

                if last_emit.elapsed().as_millis() >= 100 {
                    last_emit = Instant::now();
                    let elapsed = started.elapsed().as_secs_f64().max(0.001);
                    let speed = (bytes_done as f64) / elapsed;
                    let rem = manifest.total_plaintext_bytes.saturating_sub(bytes_done);
                    let eta_ms = if speed > 1.0 {
                        ((rem as f64 / speed) * 1000.0) as u64
                    } else {
                        0
                    };
                    on_progress(JobProgressSnapshot {
                        job_id: job_id.to_string(),
                        kind: "decrypt".to_string(),
                        phase: "decrypting".to_string(),
                        bytes_done,
                        bytes_total: manifest.total_plaintext_bytes,
                        files_done: files_restored,
                        files_total: regular_count as usize,
                        current_file: Some(entry.relative_path.clone()),
                        speed_bps: speed,
                        eta_ms,
                        error_message: None,
                        warnings: Vec::new(),
                        signature_outcome: Some(sig_outcome),
                        signer_display_name: signer_name_out.clone(),
                        signer_fingerprint: signer_fp_out.clone(),
                        output_path: Some(params.output_dir.display().to_string()),
                    });
                }

                if is_final {
                    break;
                }
            }

            writer.flush()?;
            let actual_file_hash = hex::encode(file_hasher.finalize());
            if file_bytes != entry.size_bytes || actual_file_hash != entry.sha256_hex {
                return Err(SakError::new(
                    SakErrorCode::EAuthFailed,
                    "Decrypted file digest or length mismatch against authenticated manifest.",
                ));
            }
            files_restored += 1;
        }

        let end_pos = f.stream_position()?;
        if end_pos != payload_end {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Trailing unauthenticated bytes found in payload section.",
            ));
        }

        Ok(files_restored)
    })();

    let files_restored = match decrypt_res {
        Ok(n) => n,
        Err(err) => {
            best_effort_wipe_dir(&staging_dir);
            return Err(err);
        }
    };

    // 5. All streams & digests authenticated! Atomically move staged files to output_dir without silent overwrite.
    for (idx, entry) in manifest.entries.iter().enumerate() {
        let staged = staging_dir.join(&safe_paths[idx]);
        let final_target = params.output_dir.join(&safe_paths[idx]);
        if entry.is_dir {
            std::fs::create_dir_all(&final_target)?;
            continue;
        }
        if let Some(parent) = final_target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if final_target.exists() {
            match params.overwrite_policy {
                OverwritePolicy::Rename => {
                    let safe_dest = resolve_collision_path(&final_target);
                    std::fs::rename(&staged, safe_dest)?;
                }
                OverwritePolicy::Skip => {
                    let _ = std::fs::remove_file(&staged);
                }
            }
        } else {
            std::fs::rename(&staged, &final_target)?;
        }
    }

    best_effort_wipe_dir(&staging_dir);

    on_progress(JobProgressSnapshot {
        job_id: job_id.to_string(),
        kind: "decrypt".to_string(),
        phase: "completed".to_string(),
        bytes_done: manifest.total_plaintext_bytes,
        bytes_total: manifest.total_plaintext_bytes,
        files_done: files_restored,
        files_total: files_restored,
        current_file: None,
        speed_bps: (manifest.total_plaintext_bytes as f64)
            / started.elapsed().as_secs_f64().max(0.001),
        eta_ms: 0,
        error_message: None,
        warnings: Vec::new(),
        signature_outcome: Some(sig_outcome),
        signer_display_name: signer_name_out,
        signer_fingerprint: signer_fp_out.clone(),
        output_path: Some(params.output_dir.display().to_string()),
    });

    Ok(DecryptOutcome {
        output_dir: params.output_dir.display().to_string(),
        files_restored,
        bytes_restored: manifest.total_plaintext_bytes,
        signature_outcome: sig_outcome,
        signer_fingerprint: signer_fp_out,
    })
}

/// Sweeps any leftover `.sakrypt-decrypt-*.tmp` directories inside `dir` (startup crash cleanup, §5 P12).
pub fn sweep_decrypt_staging_dirs(dir: &Path) -> usize {
    let mut cleaned = 0usize;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir()
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
                && name.starts_with(".sakrypt-decrypt-")
                && name.ends_with(".tmp")
            {
                best_effort_wipe_dir(&p);
                cleaned += 1;
            }
        }
    }
    cleaned
}

/// Helper encoding a short `.sak` signature check string (used by Signatures module M07).
#[must_use]
pub fn encode_b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_relative_path_rejects_zipslip_and_windows_reserved_paths() {
        assert!(sanitize_relative_path("../escape.txt").is_err());
        assert!(sanitize_relative_path("a/../../escape.txt").is_err());
        assert!(sanitize_relative_path("/etc/passwd").is_err());
        assert!(sanitize_relative_path("C:\\Windows\\System32\\evil.dll").is_err());
        assert!(sanitize_relative_path("").is_err());
        assert!(sanitize_relative_path(".").is_err());

        let ok = sanitize_relative_path("folder/sub/report.pdf").unwrap();
        assert_eq!(ok, PathBuf::from("folder").join("sub").join("report.pdf"));
    }

    #[test]
    fn privacy_padding_bucket_rounds_cleanly() {
        assert_eq!(PrivacyPaddingBucket::None.padding_for_size(1234), 0);
        assert_eq!(PrivacyPaddingBucket::Kb64.padding_for_size(65_536), 0);
        assert_eq!(PrivacyPaddingBucket::Kb64.padding_for_size(65_537), 65_535);
        assert_eq!(PrivacyPaddingBucket::Mb1.padding_for_size(100), 1_048_476);
        assert_eq!(PrivacyPaddingBucket::Pow2.padding_for_size(100), 65_436);
        assert_eq!(
            PrivacyPaddingBucket::Pow2.padding_for_size(70_000),
            131_072 - 70_000
        );
    }
}
