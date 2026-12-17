//! Encrypted `.sakvault` single-file containers (`M05`):
//! Argon2id KEK -> AES-256-KW per-vault CEK -> encrypted index + crash-safe atomic item blobs.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::db::{MetadataDb, VaultRow};
use crate::identity::now_iso8601_utc;
use crate::kdf::{
    ARGON2_SALT_LEN, ArgonParamsSpec, ArgonPreset, INFO_VAULT_KEK, WRAPPED_KEY_LEN,
    derive_argon2id_key, fill_os_random, hkdf_sha256_32, random_256, unwrap_cek, wrap_cek,
};
use crate::stream::{
    STREAM_ABYTES, STREAM_HEADER_LEN, SecretStreamPull, SecretStreamPush, read_chunk_exact,
};
use crate::{SakError, SakErrorCode, SakResult};

const VAULT_MAGIC: &[u8; 8] = b"SAKVLT1\0";
const VAULT_HEADER_LEN: usize = 8 + 16 + ARGON2_SALT_LEN + 12 + WRAPPED_KEY_LEN;
const VAULT_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const MAX_VAULT_INDEX_BYTES: usize = 16 * 1024 * 1024;

/// Vault summary matching `VaultSummarySchema` in `@sakrypt/shared`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSummary {
    /// Unique vault ID.
    pub id: String,
    /// User-chosen vault name.
    pub name: String,
    /// Path to `.sakvault` file.
    pub file_path: String,
    /// Locked state computed against active in-memory unlocked CEKs.
    pub locked: bool,
    /// Item count stored inside vault.
    pub item_count: usize,
    /// Total plaintext byte sum across stored items.
    pub total_plaintext_bytes: u64,
    /// Actual `.sakvault` container byte size on disk.
    pub container_size_bytes: u64,
    /// Creation timestamp.
    pub created_at: String,
    /// Last unlock timestamp.
    pub last_unlocked_at: Option<String>,
    /// Last integrity check timestamp.
    pub last_verified_at: Option<String>,
}

/// Vault item listing DTO matching `VaultItemEntrySchema` in `@sakrypt/shared`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItemEntry {
    /// Unique item ID.
    pub id: String,
    /// Relative path / filename inside vault.
    pub relative_path: String,
    /// Uncompressed plaintext size in bytes.
    pub size_bytes: u64,
    /// ISO-8601 timestamp when item was added.
    pub added_at: String,
    /// Plaintext SHA-256 hex digest.
    pub sha256_hex: String,
}

/// Result returned when verifying all encrypted blobs in a `.sakvault`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultIntegrityReport {
    /// Vault ID checked.
    pub vault_id: String,
    /// Total encrypted items verified.
    pub verified_items: usize,
    /// Total plaintext bytes authenticated.
    pub verified_bytes: u64,
    /// Verification completion timestamp.
    pub verified_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredVaultItem {
    id: String,
    relative_path: String,
    size_bytes: u64,
    added_at: String,
    sha256_hex: String,
    stream_aad_seq: u64,
    blob_offset: u64,
    blob_len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultFileIndex {
    version: u16,
    vault_name: String,
    created_at: String,
    next_seq: u64,
    items: Vec<StoredVaultItem>,
}

struct ParsedVaultHeader {
    vault_nonce: [u8; 16],
    argon_salt: [u8; ARGON2_SALT_LEN],
    argon_params: ArgonParamsSpec,
    wrapped_cek: [u8; WRAPPED_KEY_LEN],
    index_ct_len: usize,
    index_offset: u64,
}

fn next_uid(prefix: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    format!("{prefix}_{ts}_{n}")
}

fn encode_vault_header(
    vault_nonce: &[u8; 16],
    salt: &[u8; ARGON2_SALT_LEN],
    argon: ArgonParamsSpec,
    wrapped_cek: &[u8; WRAPPED_KEY_LEN],
) -> [u8; VAULT_HEADER_LEN] {
    let mut out = [0u8; VAULT_HEADER_LEN];
    out[..8].copy_from_slice(VAULT_MAGIC);
    out[8..24].copy_from_slice(vault_nonce);
    out[24..40].copy_from_slice(salt);
    out[40..44].copy_from_slice(&argon.m_cost_kib.to_be_bytes());
    out[44..48].copy_from_slice(&argon.t_cost.to_be_bytes());
    out[48..52].copy_from_slice(&argon.p_cost.to_be_bytes());
    out[52..92].copy_from_slice(wrapped_cek);
    out
}

fn read_vault_header(file: &mut File) -> SakResult<ParsedVaultHeader> {
    let total_len = file.metadata()?.len();
    if total_len < (VAULT_HEADER_LEN + 4) as u64 {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "File is too short to be a valid .sakvault container.",
        ));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut hdr = [0u8; VAULT_HEADER_LEN];
    file.read_exact(&mut hdr)?;
    if &hdr[..8] != VAULT_MAGIC {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Invalid .sakvault file header magic.",
        ));
    }
    let mut vault_nonce = [0u8; 16];
    vault_nonce.copy_from_slice(&hdr[8..24]);
    let mut argon_salt = [0u8; ARGON2_SALT_LEN];
    argon_salt.copy_from_slice(&hdr[24..40]);
    let m_cost_kib = u32::from_be_bytes([hdr[40], hdr[41], hdr[42], hdr[43]]);
    let t_cost = u32::from_be_bytes([hdr[44], hdr[45], hdr[46], hdr[47]]);
    let p_cost = u32::from_be_bytes([hdr[48], hdr[49], hdr[50], hdr[51]]);
    if !(1024..=2 * 1024 * 1024).contains(&m_cost_kib) || t_cost == 0 || p_cost == 0 {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Corrupt Argon2id KDF parameters inside .sakvault header.",
        ));
    }
    let mut wrapped_cek = [0u8; WRAPPED_KEY_LEN];
    wrapped_cek.copy_from_slice(&hdr[52..92]);

    let mut len_be = [0u8; 4];
    file.read_exact(&mut len_be)?;
    let index_ct_len = u32::from_be_bytes(len_be) as usize;
    if !(STREAM_HEADER_LEN + STREAM_ABYTES..=MAX_VAULT_INDEX_BYTES).contains(&index_ct_len)
        || ((VAULT_HEADER_LEN + 4 + index_ct_len) as u64) > total_len
    {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Corrupt vault index length.",
        ));
    }

    Ok(ParsedVaultHeader {
        vault_nonce,
        argon_salt,
        argon_params: ArgonParamsSpec {
            m_cost_kib,
            t_cost,
            p_cost,
        },
        wrapped_cek,
        index_ct_len,
        index_offset: (VAULT_HEADER_LEN + 4) as u64,
    })
}

fn index_aad(vault_nonce: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(26);
    aad.extend_from_slice(vault_nonce);
    aad.extend_from_slice(b"VLT-INDEX");
    aad
}

fn item_aad(vault_nonce: &[u8; 16], seq: u64) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[..16].copy_from_slice(vault_nonce);
    aad[16..24].copy_from_slice(&seq.to_be_bytes());
    aad
}

fn encrypt_index(
    cek: &[u8; 32],
    vault_nonce: &[u8; 16],
    index: &VaultFileIndex,
) -> SakResult<Vec<u8>> {
    let raw = serde_json::to_vec(index)
        .map_err(|_| SakError::new(SakErrorCode::EInternal, "Failed to serialize vault index."))?;
    let (mut push, hdr) = SecretStreamPush::init(cek);
    let mut ct = vec![0u8; raw.len() + STREAM_ABYTES];
    let aad = index_aad(vault_nonce);
    let ct_len = push.push_into(&raw, &mut ct, Some(&aad), true)?;

    let mut framed = Vec::with_capacity(STREAM_HEADER_LEN + ct_len);
    framed.extend_from_slice(&hdr);
    framed.extend_from_slice(&ct[..ct_len]);
    Ok(framed)
}

fn decrypt_index(
    file: &mut File,
    parsed: &ParsedVaultHeader,
    cek: &[u8; 32],
) -> SakResult<(VaultFileIndex, u64)> {
    file.seek(SeekFrom::Start(parsed.index_offset))?;
    let mut framed = vec![0u8; parsed.index_ct_len];
    file.read_exact(&mut framed)?;
    let (hdr_slice, ct_slice) = framed.split_at(STREAM_HEADER_LEN);
    let mut hdr = [0u8; STREAM_HEADER_LEN];
    hdr.copy_from_slice(hdr_slice);

    let mut pull = SecretStreamPull::init(&hdr, cek);
    let mut pt = vec![0u8; ct_slice.len()];
    let aad = index_aad(&parsed.vault_nonce);
    let (pt_len, _is_final) = pull.pull_into(ct_slice, &mut pt, Some(&aad))?;
    let idx: VaultFileIndex = serde_json::from_slice(&pt[..pt_len]).map_err(|_| {
        SakError::new(
            SakErrorCode::EAuthFailed,
            "Vault index authentication succeeded but JSON was malformed.",
        )
    })?;
    let payload_start = parsed.index_offset + (parsed.index_ct_len as u64);
    Ok((idx, payload_start))
}

fn write_empty_vault_file(
    file_path: &Path,
    name: &str,
    created_at: &str,
    password: &str,
    preset: ArgonPreset,
) -> SakResult<(u64, String)> {
    if password.len() < 8 {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Vault passphrase must be at least 8 characters.",
        ));
    }
    if let Some(parent) = file_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut vault_nonce = [0u8; 16];
    let mut argon_salt = [0u8; ARGON2_SALT_LEN];
    fill_os_random(&mut vault_nonce)?;
    fill_os_random(&mut argon_salt)?;

    let argon_params = preset.params();
    let master = derive_argon2id_key(password.as_bytes(), &argon_salt, argon_params)?;
    let kek = hkdf_sha256_32(Some(&vault_nonce), &*master, INFO_VAULT_KEK)?;
    let cek = random_256()?;
    let wrapped_cek = wrap_cek(&kek, &cek)?;

    let hdr = encode_vault_header(&vault_nonce, &argon_salt, argon_params, &wrapped_cek);
    let idx = VaultFileIndex {
        version: 1,
        vault_name: name.to_string(),
        created_at: created_at.to_string(),
        next_seq: 1,
        items: Vec::new(),
    };
    let idx_framed = encrypt_index(&cek, &vault_nonce, &idx)?;

    let tmp_path = temp_vault_path(file_path);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&hdr)?;
        f.write_all(&(idx_framed.len() as u32).to_be_bytes())?;
        f.write_all(&idx_framed)?;
        f.flush()?;
        f.sync_data()?;
    }
    std::fs::rename(&tmp_path, file_path)?;
    let container_len = std::fs::metadata(file_path)?.len();
    Ok((container_len, name.to_string()))
}

fn temp_vault_path(vault_path: &Path) -> PathBuf {
    if vault_path.extension().and_then(|e| e.to_str()) == Some("sakvault") {
        PathBuf::from(format!("{}.tmp", vault_path.display()))
    } else {
        PathBuf::from(format!("{}.sakvault.tmp", vault_path.display()))
    }
}

/// Creates a brand new `.sakvault` container and registers it in SQLite.
///
/// # Errors
///
/// Returns [`SakError`] on invalid passphrase, existing file, or I/O failure.
pub fn create_vault(
    db: &MetadataDb,
    name: &str,
    file_path: &Path,
    password: &str,
    preset: ArgonPreset,
) -> SakResult<VaultSummary> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 80 {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Vault name must be between 1 and 80 characters.",
        ));
    }
    if file_path.exists() {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "A file already exists at the selected .sakvault path.",
        ));
    }

    let created_at = now_iso8601_utc();
    let (container_size_bytes, clean_name) =
        write_empty_vault_file(file_path, trimmed, &created_at, password, preset)?;
    let id = next_uid("vlt");
    let row = VaultRow {
        id: id.clone(),
        name: clean_name.clone(),
        file_path: file_path.display().to_string(),
        item_count: 0,
        total_plaintext_bytes: 0,
        container_size_bytes,
        created_at: created_at.clone(),
        last_unlocked_at: None,
        last_verified_at: None,
    };
    db.upsert_vault(&row)?;

    Ok(VaultSummary {
        id,
        name: clean_name,
        file_path: row.file_path,
        locked: true,
        item_count: 0,
        total_plaintext_bytes: 0,
        container_size_bytes,
        created_at,
        last_unlocked_at: None,
        last_verified_at: None,
    })
}

/// Registers an existing `.sakvault` container on disk into the local SQLite database.
///
/// # Errors
///
/// Returns [`SakError`] if header validation fails or file cannot be read.
pub fn register_existing_vault(
    db: &MetadataDb,
    name_override: Option<&str>,
    file_path: &Path,
) -> SakResult<VaultSummary> {
    let mut f = File::open(file_path)?;
    let _ = read_vault_header(&mut f)?;
    let container_size_bytes = f.metadata()?.len();
    let default_name = file_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Imported Vault");
    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name)
        .to_string();

    let path_str = file_path.display().to_string();
    if let Some(existing) = db
        .list_vaults()?
        .into_iter()
        .find(|v| v.file_path == path_str)
    {
        return Ok(VaultSummary {
            id: existing.id,
            name: existing.name,
            file_path: existing.file_path,
            locked: true,
            item_count: existing.item_count,
            total_plaintext_bytes: existing.total_plaintext_bytes,
            container_size_bytes,
            created_at: existing.created_at,
            last_unlocked_at: existing.last_unlocked_at,
            last_verified_at: existing.last_verified_at,
        });
    }

    let id = next_uid("vlt");
    let created_at = now_iso8601_utc();
    let row = VaultRow {
        id: id.clone(),
        name: name.clone(),
        file_path: path_str.clone(),
        item_count: 0,
        total_plaintext_bytes: 0,
        container_size_bytes,
        created_at: created_at.clone(),
        last_unlocked_at: None,
        last_verified_at: None,
    };
    db.upsert_vault(&row)?;
    Ok(VaultSummary {
        id,
        name,
        file_path: path_str,
        locked: true,
        item_count: 0,
        total_plaintext_bytes: 0,
        container_size_bytes,
        created_at,
        last_unlocked_at: None,
        last_verified_at: None,
    })
}

/// Lists all registered vaults with live lock state.
///
/// # Errors
///
/// Returns [`SakErrorCode::EStorage`] on SQL failure.
pub fn list_vaults(
    db: &MetadataDb,
    unlocked_ids: &HashSet<String>,
) -> SakResult<Vec<VaultSummary>> {
    let rows = db.list_vaults()?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let disk_size =
                std::fs::metadata(&r.file_path).map_or(r.container_size_bytes, |m| m.len());
            VaultSummary {
                locked: !unlocked_ids.contains(&r.id),
                id: r.id,
                name: r.name,
                file_path: r.file_path,
                item_count: r.item_count,
                total_plaintext_bytes: r.total_plaintext_bytes,
                container_size_bytes: disk_size,
                created_at: r.created_at,
                last_unlocked_at: r.last_unlocked_at,
                last_verified_at: r.last_verified_at,
            }
        })
        .collect())
}

/// Unlocks a `.sakvault` container using `password`, returning its zeroized CEK and decrypted item index.
///
/// # Errors
///
/// Returns [`SakErrorCode::EAuthFailed`] if passphrase fails Argon2id/AES-KW/Poly1305 verification.
pub fn unlock_vault(
    db: &MetadataDb,
    vault_id: &str,
    password: &str,
) -> SakResult<(Zeroizing<[u8; 32]>, Vec<VaultItemEntry>)> {
    let row = db
        .get_vault(vault_id)?
        .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Vault not found."))?;
    let mut file = File::open(&row.file_path)?;
    let parsed = read_vault_header(&mut file)?;

    let master = derive_argon2id_key(password.as_bytes(), &parsed.argon_salt, parsed.argon_params)?;
    let kek = hkdf_sha256_32(Some(&parsed.vault_nonce), &*master, INFO_VAULT_KEK)?;
    let cek = unwrap_cek(&kek, &parsed.wrapped_cek)?;

    let (idx, _payload_start) = decrypt_index(&mut file, &parsed, &cek)?;
    let now = now_iso8601_utc();
    let total_pt: u64 = idx.items.iter().map(|i| i.size_bytes).sum();
    let container_sz = file.metadata()?.len();
    db.update_vault_stats(
        vault_id,
        idx.items.len(),
        total_pt,
        container_sz,
        Some(&now),
        None,
    )?;

    let entries = idx
        .items
        .into_iter()
        .map(|i| VaultItemEntry {
            id: i.id,
            relative_path: i.relative_path,
            size_bytes: i.size_bytes,
            added_at: i.added_at,
            sha256_hex: i.sha256_hex,
        })
        .collect();
    Ok((cek, entries))
}

/// Reads the decrypted item list for an already-unlocked vault without re-running Argon2id.
///
/// # Errors
///
/// Returns [`SakError`] if file cannot be read or CEK fails authentication.
pub fn list_vault_items(
    db: &MetadataDb,
    vault_id: &str,
    cek: &[u8; 32],
) -> SakResult<Vec<VaultItemEntry>> {
    let row = db
        .get_vault(vault_id)?
        .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Vault not found."))?;
    let mut file = File::open(&row.file_path)?;
    let parsed = read_vault_header(&mut file)?;
    let (idx, _) = decrypt_index(&mut file, &parsed, cek)?;
    Ok(idx
        .items
        .into_iter()
        .map(|i| VaultItemEntry {
            id: i.id,
            relative_path: i.relative_path,
            size_bytes: i.size_bytes,
            added_at: i.added_at,
            sha256_hex: i.sha256_hex,
        })
        .collect())
}

fn rewrite_vault_container(
    vault_path: &Path,
    cek: &[u8; 32],
    mutate: impl FnOnce(
        &mut File,
        &ParsedVaultHeader,
        u64,
        &mut VaultFileIndex,
        &mut Vec<StoredVaultItem>,
        &mut BufWriter<File>,
    ) -> SakResult<()>,
) -> SakResult<(VaultFileIndex, u64)> {
    let mut src_file = File::open(vault_path)?;
    let parsed = read_vault_header(&mut src_file)?;
    let mut hdr_bytes = [0u8; VAULT_HEADER_LEN];
    src_file.seek(SeekFrom::Start(0))?;
    src_file.read_exact(&mut hdr_bytes)?;

    let (mut old_idx, old_payload_start) = decrypt_index(&mut src_file, &parsed, cek)?;

    // Stream updated blobs into a crash-safe temporary blob file first so index offset length stays exact!
    let blob_tmp = PathBuf::from(format!("{}.blobs.tmp", vault_path.display()));
    let mut updated_items: Vec<StoredVaultItem> = Vec::new();
    {
        let out_blobs = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&blob_tmp)?;
        let mut writer = BufWriter::with_capacity(VAULT_CHUNK_BYTES, out_blobs);
        if let Err(err) = mutate(
            &mut src_file,
            &parsed,
            old_payload_start,
            &mut old_idx,
            &mut updated_items,
            &mut writer,
        ) {
            drop(writer);
            let _ = std::fs::remove_file(&blob_tmp);
            return Err(err);
        }
        writer.flush()?;
    }

    old_idx.items = updated_items;
    let new_idx_framed = encrypt_index(cek, &parsed.vault_nonce, &old_idx)?;

    let final_tmp = temp_vault_path(vault_path);
    {
        let out_f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&final_tmp)?;
        let mut w = BufWriter::with_capacity(VAULT_CHUNK_BYTES, out_f);
        w.write_all(&hdr_bytes)?;
        w.write_all(&(new_idx_framed.len() as u32).to_be_bytes())?;
        w.write_all(&new_idx_framed)?;

        let mut blob_reader = File::open(&blob_tmp)?;
        std::io::copy(&mut blob_reader, &mut w)?;
        w.flush()?;
        w.get_ref().sync_data()?;
    }
    let _ = std::fs::remove_file(&blob_tmp);
    drop(src_file);
    std::fs::rename(&final_tmp, vault_path)?;
    let container_len = std::fs::metadata(vault_path)?.len();
    Ok((old_idx, container_len))
}

fn copy_exact_bytes(src: &mut File, dst: &mut BufWriter<File>, mut len: u64) -> SakResult<()> {
    let mut buf = vec![0u8; 1024 * 1024];
    while len > 0 {
        let want = usize::try_from(len.min(buf.len() as u64)).unwrap_or(1024 * 1024);
        src.read_exact(&mut buf[..want])?;
        dst.write_all(&buf[..want])?;
        len -= want as u64;
    }
    Ok(())
}

/// Adds files from disk into an unlocked `.sakvault` atomically without leaving plaintext on disk.
///
/// # Errors
///
/// Returns [`SakError`] on invalid inputs or I/O failures.
pub fn add_files_to_vault(
    db: &MetadataDb,
    vault_id: &str,
    cek: &[u8; 32],
    files: &[PathBuf],
) -> SakResult<Vec<VaultItemEntry>> {
    if files.is_empty() {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Select at least one file to add to vault.",
        ));
    }
    let row = db
        .get_vault(vault_id)?
        .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Vault not found."))?;
    let vault_path = PathBuf::from(&row.file_path);

    let (new_idx, container_sz) = rewrite_vault_container(
        &vault_path,
        cek,
        |src_file, parsed, old_payload_start, idx, updated_items, writer| {
            let mut cursor_offset = 0u64;
            for existing in &idx.items {
                src_file.seek(SeekFrom::Start(old_payload_start + existing.blob_offset))?;
                copy_exact_bytes(src_file, writer, existing.blob_len)?;
                let mut cloned = existing.clone();
                cloned.blob_offset = cursor_offset;
                cursor_offset += cloned.blob_len;
                updated_items.push(cloned);
            }

            let mut pt_curr = vec![0u8; VAULT_CHUNK_BYTES];
            let mut pt_next = vec![0u8; VAULT_CHUNK_BYTES];
            let mut ct_buf = vec![0u8; VAULT_CHUNK_BYTES + STREAM_ABYTES];

            for src_path in files {
                if !src_path.is_file() {
                    continue;
                }
                let base = src_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("item")
                    .to_string();
                // Avoid duplicate entry path by suffixing safely
                let mut rel = base.clone();
                let mut suffix = 2usize;
                while updated_items.iter().any(|it| it.relative_path == rel) {
                    rel = format!("{base} ({suffix})");
                    suffix += 1;
                }

                let seq = idx.next_seq;
                idx.next_seq = idx.next_seq.saturating_add(1);
                let aad = item_aad(&parsed.vault_nonce, seq);
                let blob_start = cursor_offset;

                let (mut push, hdr) = SecretStreamPush::init(cek);
                writer.write_all(&hdr)?;
                cursor_offset += hdr.len() as u64;

                let mut in_file = File::open(src_path)?;
                let mut hasher = Sha256::new();
                let mut pt_size = 0u64;
                let mut curr_len = read_chunk_exact(&mut in_file, &mut pt_curr)?;
                if curr_len == 0 {
                    let ct_len = push.push_into(&[], &mut ct_buf, Some(&aad), true)?;
                    writer.write_all(&(ct_len as u32).to_le_bytes())?;
                    writer.write_all(&ct_buf[..ct_len])?;
                    cursor_offset += 4 + ct_len as u64;
                } else {
                    loop {
                        hasher.update(&pt_curr[..curr_len]);
                        pt_size += curr_len as u64;
                        let next_len = read_chunk_exact(&mut in_file, &mut pt_next)?;
                        let is_final = next_len == 0;
                        let ct_len = push.push_into(
                            &pt_curr[..curr_len],
                            &mut ct_buf,
                            Some(&aad),
                            is_final,
                        )?;
                        writer.write_all(&(ct_len as u32).to_le_bytes())?;
                        writer.write_all(&ct_buf[..ct_len])?;
                        cursor_offset += 4 + ct_len as u64;
                        if is_final {
                            break;
                        }
                        std::mem::swap(&mut pt_curr, &mut pt_next);
                        curr_len = next_len;
                    }
                }

                updated_items.push(StoredVaultItem {
                    id: next_uid("vitem"),
                    relative_path: rel,
                    size_bytes: pt_size,
                    added_at: now_iso8601_utc(),
                    sha256_hex: hex::encode(hasher.finalize()),
                    stream_aad_seq: seq,
                    blob_offset: blob_start,
                    blob_len: cursor_offset - blob_start,
                });
            }
            Ok(())
        },
    )?;

    let total_pt: u64 = new_idx.items.iter().map(|i| i.size_bytes).sum();
    db.update_vault_stats(
        vault_id,
        new_idx.items.len(),
        total_pt,
        container_sz,
        None,
        None,
    )?;

    Ok(new_idx
        .items
        .into_iter()
        .map(|i| VaultItemEntry {
            id: i.id,
            relative_path: i.relative_path,
            size_bytes: i.size_bytes,
            added_at: i.added_at,
            sha256_hex: i.sha256_hex,
        })
        .collect())
}

/// Removes an item from an unlocked `.sakvault` via crash-safe container rewrite.
///
/// # Errors
///
/// Returns [`SakError`] if missing or rewrite fails.
pub fn remove_vault_item(
    db: &MetadataDb,
    vault_id: &str,
    cek: &[u8; 32],
    item_id: &str,
) -> SakResult<Vec<VaultItemEntry>> {
    let row = db
        .get_vault(vault_id)?
        .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Vault not found."))?;
    let vault_path = PathBuf::from(&row.file_path);

    let (new_idx, container_sz) = rewrite_vault_container(
        &vault_path,
        cek,
        |src_file, _parsed, old_payload_start, idx, updated_items, writer| {
            let mut found = false;
            let mut cursor_offset = 0u64;
            for existing in &idx.items {
                if existing.id == item_id {
                    found = true;
                    continue;
                }
                src_file.seek(SeekFrom::Start(old_payload_start + existing.blob_offset))?;
                copy_exact_bytes(src_file, writer, existing.blob_len)?;
                let mut cloned = existing.clone();
                cloned.blob_offset = cursor_offset;
                cursor_offset += cloned.blob_len;
                updated_items.push(cloned);
            }
            if !found {
                return Err(SakError::new(
                    SakErrorCode::ENotFound,
                    "Vault item not found.",
                ));
            }
            Ok(())
        },
    )?;

    let total_pt: u64 = new_idx.items.iter().map(|i| i.size_bytes).sum();
    db.update_vault_stats(
        vault_id,
        new_idx.items.len(),
        total_pt,
        container_sz,
        None,
        None,
    )?;

    Ok(new_idx
        .items
        .into_iter()
        .map(|i| VaultItemEntry {
            id: i.id,
            relative_path: i.relative_path,
            size_bytes: i.size_bytes,
            added_at: i.added_at,
            sha256_hex: i.sha256_hex,
        })
        .collect())
}

/// Extracts and authenticates a single item from an unlocked `.sakvault` to `dest_path`.
///
/// Only publishes `dest_path` after all stream AEAD tags AND SHA-256 hash match!
///
/// # Errors
///
/// Returns [`SakError`] on auth failure or I/O error.
pub fn extract_vault_item(
    db: &MetadataDb,
    vault_id: &str,
    cek: &[u8; 32],
    item_id: &str,
    dest_path: &Path,
) -> SakResult<()> {
    let row = db
        .get_vault(vault_id)?
        .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Vault not found."))?;
    let mut file = File::open(&row.file_path)?;
    let parsed = read_vault_header(&mut file)?;
    let (idx, payload_start) = decrypt_index(&mut file, &parsed, cek)?;

    let item = idx
        .items
        .iter()
        .find(|i| i.id == item_id)
        .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Vault item not found."))?;

    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let stage_path = PathBuf::from(format!("{}.sakvlt.tmp", dest_path.display()));
    let res = (|| -> SakResult<()> {
        file.seek(SeekFrom::Start(payload_start + item.blob_offset))?;
        let blob_end = payload_start + item.blob_offset + item.blob_len;
        let mut hdr = [0u8; STREAM_HEADER_LEN];
        file.read_exact(&mut hdr)?;
        let mut pull = SecretStreamPull::init(&hdr, cek);
        let aad = item_aad(&parsed.vault_nonce, item.stream_aad_seq);

        let mut out_file = File::create(&stage_path)?;
        let mut ct_buf = vec![0u8; VAULT_CHUNK_BYTES + STREAM_ABYTES];
        let mut pt_buf = vec![0u8; VAULT_CHUNK_BYTES];
        let mut hasher = Sha256::new();
        let mut written = 0u64;

        loop {
            let mut len_le = [0u8; 4];
            file.read_exact(&mut len_le)?;
            let ct_len = u32::from_le_bytes(len_le) as usize;
            if ct_len < STREAM_ABYTES || ct_len > ct_buf.len() {
                return Err(SakError::new(
                    SakErrorCode::EAuthFailed,
                    "Corrupt encrypted chunk inside vault item.",
                ));
            }
            file.read_exact(&mut ct_buf[..ct_len])?;
            let (pt_len, is_final) = pull.pull_into(&ct_buf[..ct_len], &mut pt_buf, Some(&aad))?;
            out_file.write_all(&pt_buf[..pt_len])?;
            hasher.update(&pt_buf[..pt_len]);
            written += pt_len as u64;
            if is_final {
                break;
            }
        }
        out_file.flush()?;
        drop(out_file);

        if file.stream_position()? != blob_end
            || written != item.size_bytes
            || hex::encode(hasher.finalize()) != item.sha256_hex
        {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Vault item digest or length failed verification.",
            ));
        }
        Ok(())
    })();

    if let Err(e) = res {
        let _ = std::fs::remove_file(&stage_path);
        return Err(e);
    }
    std::fs::rename(&stage_path, dest_path)?;
    Ok(())
}

/// Streams and authenticates EVERY item inside an unlocked `.sakvault` container.
///
/// # Errors
///
/// Returns [`SakErrorCode::EAuthFailed`] if any chunk or digest has been tampered with.
pub fn verify_vault_integrity(
    db: &MetadataDb,
    vault_id: &str,
    cek: &[u8; 32],
) -> SakResult<VaultIntegrityReport> {
    let row = db
        .get_vault(vault_id)?
        .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Vault not found."))?;
    let mut file = File::open(&row.file_path)?;
    let parsed = read_vault_header(&mut file)?;
    let (idx, payload_start) = decrypt_index(&mut file, &parsed, cek)?;

    let mut ct_buf = vec![0u8; VAULT_CHUNK_BYTES + STREAM_ABYTES];
    let mut pt_buf = vec![0u8; VAULT_CHUNK_BYTES];
    let mut verified_bytes = 0u64;

    for item in &idx.items {
        file.seek(SeekFrom::Start(payload_start + item.blob_offset))?;
        let blob_end = payload_start + item.blob_offset + item.blob_len;
        let mut hdr = [0u8; STREAM_HEADER_LEN];
        file.read_exact(&mut hdr)?;
        let mut pull = SecretStreamPull::init(&hdr, cek);
        let aad = item_aad(&parsed.vault_nonce, item.stream_aad_seq);
        let mut hasher = Sha256::new();
        let mut size_acc = 0u64;

        loop {
            let mut len_le = [0u8; 4];
            file.read_exact(&mut len_le)?;
            let ct_len = u32::from_le_bytes(len_le) as usize;
            if ct_len < STREAM_ABYTES || ct_len > ct_buf.len() {
                return Err(SakError::new(
                    SakErrorCode::EAuthFailed,
                    "Vault integrity check failed: invalid chunk length.",
                ));
            }
            file.read_exact(&mut ct_buf[..ct_len])?;
            let (pt_len, is_final) = pull.pull_into(&ct_buf[..ct_len], &mut pt_buf, Some(&aad))?;
            hasher.update(&pt_buf[..pt_len]);
            size_acc += pt_len as u64;
            if is_final {
                break;
            }
        }
        if file.stream_position()? != blob_end
            || size_acc != item.size_bytes
            || hex::encode(hasher.finalize()) != item.sha256_hex
        {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                format!(
                    "Vault item '{}' failed integrity check.",
                    item.relative_path
                ),
            ));
        }
        verified_bytes += size_acc;
    }

    let now = now_iso8601_utc();
    let container_sz = file.metadata()?.len();
    db.update_vault_stats(
        vault_id,
        idx.items.len(),
        verified_bytes,
        container_sz,
        None,
        Some(&now),
    )?;

    Ok(VaultIntegrityReport {
        vault_id: vault_id.to_string(),
        verified_items: idx.items.len(),
        verified_bytes,
        verified_at: now,
    })
}
