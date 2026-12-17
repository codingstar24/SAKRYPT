//! Key Guardian (`M06`): encrypted `.sakkey` identity backups, printable offline recovery kits,
//! optional trusted recovery-recipient wrapping (`ML-KEM-1024`), and fresh-machine restore.

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::identity::{IdentityManager, SakIdentitySummary, now_iso8601_utc};
use crate::kdf::{
    ARGON2_SALT_LEN, ArgonParamsSpec, ArgonPreset, INFO_BACKUP_KEK, WRAPPED_KEY_LEN,
    derive_argon2id_key, fill_os_random, hkdf_sha256_32, random_256, sha256, unwrap_cek, wrap_cek,
};
use crate::pqc::{
    IdentitySecretSeeds, MLDSA87_SEED_LEN, MLKEM1024_SEED_LEN, PublicBundle, RecipientKemEnvelope,
    kem_decapsulate_and_unwrap, kem_encapsulate_and_wrap,
};
use crate::stream::{STREAM_ABYTES, STREAM_HEADER_LEN, SecretStreamPull, SecretStreamPush};
use crate::{SakError, SakErrorCode, SakResult};

/// Encrypted `.sakkey` v1 backup envelope (`SAKRYPT-SAKKEY-V1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SakKeyBackupFile {
    /// Must be `"SAKRYPT-SAKKEY-V1"`.
    pub schema: String,
    /// Original SAK ID name.
    pub identity_name: String,
    /// Optional note.
    pub identity_note: Option<String>,
    /// Canonical 64-char SHA-256 fingerprint of backed-up public keys.
    pub identity_fingerprint: String,
    /// ISO-8601 UTC backup timestamp.
    pub backed_up_at: String,
    /// Base64 random 24-byte secretbox nonce & envelope HKDF salt (`24B`).
    pub nonce_b64: String,
    /// Base64 16-byte Argon2id salt.
    pub argon_salt_b64: String,
    /// Explicit Argon2id parameters protecting passphrase CEK slot.
    pub argon_params: ArgonParamsSpec,
    /// Base64 40-byte AES-256-KW wrapped CEK unlocked by backup passphrase.
    pub wrapped_cek_passphrase_b64: String,
    /// Optional trusted recovery recipient slot (`ML-KEM-1024` wrapped CEK).
    pub recovery_recipient_slot: Option<RecoveryRecipientSlot>,
    /// Authenticated ciphertext of inner `BackupSecretPayload`.
    pub ciphertext_b64: String,
}

/// Optional recovery recipient slot inside `.sakkey`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryRecipientSlot {
    /// Recovery contact display name.
    pub recipient_name: String,
    /// Canonical fingerprint of recovery contact.
    pub recipient_fingerprint: String,
    /// `ML-KEM-1024` CT + `AES-256-KW` wrapped CEK.
    pub kem_envelope: RecipientKemEnvelope,
}

/// Public preview information inspected from a `.sakkey` file before unlocking.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SakKeyPreview {
    /// Original identity name.
    pub identity_name: String,
    /// 64-char SHA-256 fingerprint.
    pub identity_fingerprint: String,
    /// Backup creation timestamp.
    pub backed_up_at: String,
    /// Whether a recovery recipient slot exists.
    pub has_recovery_recipient: bool,
    /// Fingerprint of trusted recovery recipient if present.
    pub recovery_recipient_fingerprint: Option<String>,
    /// Recovery recipient name if present.
    pub recovery_recipient_name: Option<String>,
    /// Matching local SAK ID ID if the user holds the recovery key locally.
    pub matching_local_recovery_id: Option<String>,
}

/// Export outcome including the `.sakkey` path and printable offline recovery kit text.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyBackupExportOutcome {
    /// Path written for encrypted `.sakkey`.
    pub output_path: String,
    /// SHA-256 checksum hex of the written `.sakkey` file.
    pub file_sha256_hex: String,
    /// Printable offline recovery kit plain-text sheet.
    pub printable_kit_text: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupSecretPayload {
    kem_seed_b64: String,
    dsa_seed_b64: String,
    internal_id_b64: String,
}

/// Exports an encrypted `.sakkey` backup for `identity_id` protected by `backup_passphrase`
/// and optional `recovery_contact_id` (`ML-KEM-1024` recipient wrap), then updates SQLite backup freshness.
///
/// # Errors
///
/// Returns [`SakError`] on invalid passphrase, wrong identity passphrase, or I/O failure.
#[allow(clippy::too_many_arguments)]
pub fn export_sakkey_backup(
    mgr: &IdentityManager,
    identity_id: &str,
    identity_passphrase: Option<&str>,
    backup_passphrase: &str,
    preset: ArgonPreset,
    recovery_contact_id: Option<&str>,
    output_path: &Path,
) -> SakResult<KeyBackupExportOutcome> {
    if backup_passphrase.len() < 12 {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Backup passphrase must be at least 12 characters.",
        ));
    }

    let id_summary = mgr
        .list_identities(true)?
        .into_iter()
        .find(|i| i.id == identity_id)
        .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "SAK ID not found."))?;
    let seeds = mgr.load_identity_seeds(identity_id, identity_passphrase)?;

    let recovery_slot_info: Option<(String, String, PublicBundle)> = if let Some(cid) =
        recovery_contact_id.filter(|s| !s.trim().is_empty())
    {
        let (_cname, cbundle) = mgr.load_contact_public_bundle(cid)?;
        let contact_row = mgr
            .list_contacts()?
            .into_iter()
            .find(|c| c.id == cid)
            .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Recovery contact missing."))?;
        Some((contact_row.name, contact_row.fingerprint, cbundle))
    } else {
        None
    };

    let mut nonce_24 = [0u8; 24];
    let mut argon_salt = [0u8; ARGON2_SALT_LEN];
    fill_os_random(&mut nonce_24)?;
    fill_os_random(&mut argon_salt)?;

    let argon_params = preset.params();
    let master = derive_argon2id_key(backup_passphrase.as_bytes(), &argon_salt, argon_params)?;
    let kek_pw = hkdf_sha256_32(Some(&nonce_24[..16]), &*master, INFO_BACKUP_KEK)?;
    let cek = random_256()?;
    let wrapped_pw = wrap_cek(&kek_pw, &cek)?;

    let rec_slot = if let Some((rname, rfp, rbundle)) = recovery_slot_info {
        let mut ctx_nonce = [0u8; 16];
        ctx_nonce.copy_from_slice(&nonce_24[..16]);
        let env = kem_encapsulate_and_wrap(&rbundle.kem_ek_bytes, &cek, &ctx_nonce)?;
        Some(RecoveryRecipientSlot {
            recipient_name: rname,
            recipient_fingerprint: rfp,
            kem_envelope: env,
        })
    } else {
        None
    };

    let payload = BackupSecretPayload {
        kem_seed_b64: B64.encode(seeds.kem_seed),
        dsa_seed_b64: B64.encode(seeds.dsa_seed),
        internal_id_b64: B64.encode(seeds.internal_id),
    };
    let payload_json =
        Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| {
            SakError::new(SakErrorCode::EInternal, "Failed to encode backup payload.")
        })?);

    let (mut push, hdr) = SecretStreamPush::init(&cek);
    let mut ct_only = vec![0u8; payload_json.len() + STREAM_ABYTES];
    let mut aad = Vec::with_capacity(41);
    aad.extend_from_slice(b"SAKRYPT-SAKKEY-V1");
    aad.extend_from_slice(&nonce_24);
    let ct_len = push.push_into(&payload_json, &mut ct_only, Some(&aad), true)?;

    let mut framed = Vec::with_capacity(STREAM_HEADER_LEN + ct_len);
    framed.extend_from_slice(&hdr);
    framed.extend_from_slice(&ct_only[..ct_len]);

    let backed_up_at = now_iso8601_utc();
    let doc = SakKeyBackupFile {
        schema: "SAKRYPT-SAKKEY-V1".to_string(),
        identity_name: id_summary.name.clone(),
        identity_note: id_summary.note.clone(),
        identity_fingerprint: id_summary.fingerprint.clone(),
        backed_up_at: backed_up_at.clone(),
        nonce_b64: B64.encode(nonce_24),
        argon_salt_b64: B64.encode(argon_salt),
        argon_params,
        wrapped_cek_passphrase_b64: B64.encode(wrapped_pw),
        recovery_recipient_slot: rec_slot.clone(),
        ciphertext_b64: B64.encode(&framed),
    };

    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json_bytes = serde_json::to_vec_pretty(&doc)
        .map_err(|_| SakError::new(SakErrorCode::EInternal, "Failed to encode .sakkey JSON."))?;
    let tmp_path = Path::new(&format!("{}.tmp", output_path.display())).to_path_buf();
    std::fs::write(&tmp_path, &json_bytes)?;
    std::fs::rename(&tmp_path, output_path)?;

    let file_sha256_hex = hex::encode(sha256(&json_bytes));
    let backup_kind = if rec_slot.is_some() {
        "sakkey+recipient"
    } else {
        "sakkey"
    };
    mgr.db().mark_identity_backed_up(
        identity_id,
        backup_kind,
        &backed_up_at,
        rec_slot.as_ref().map(|r| r.recipient_fingerprint.as_str()),
    )?;

    let printable_kit_text = format_printable_recovery_kit(&doc, &file_sha256_hex, output_path);
    Ok(KeyBackupExportOutcome {
        output_path: output_path.display().to_string(),
        file_sha256_hex,
        printable_kit_text,
    })
}

/// Generates a structured offline paper recovery worksheet accompanying a `.sakkey` archive.
#[must_use]
pub fn format_printable_recovery_kit(
    doc: &SakKeyBackupFile,
    file_sha256_hex: &str,
    output_path: &Path,
) -> String {
    let rec_line = match &doc.recovery_recipient_slot {
        Some(r) => format!("{} ({})", r.recipient_name, r.recipient_fingerprint),
        None => "(None configured — backup passphrase only)".to_string(),
    };
    format!(
        "========================================================================\n\
         SAKRYPT KEY GUARDIAN — OFFLINE RECOVERY WORKSHEET (Profile PQ1)\n\
         ========================================================================\n\
         Identity Name:       {}\n\
         Key Fingerprint:     {}\n\
         Backed Up At (UTC):  {}\n\
         Backup File Name:    {}\n\
         Archive SHA-256:     {}\n\
         Argon2id Params:     m={} KiB, t={}, p={}\n\
         Trusted Recovery ID: {}\n\
         ------------------------------------------------------------------------\n\
         BACKUP PASSPHRASE REMINDER / HINT (DO NOT WRITE EXACT PASSWORD WITH USB):\n\
         Hint: __________________________________________________________________\n\
         \n\
         RECOVERY INSTRUCTIONS:\n\
         1. Keep the .sakkey archive on offline storage separate from this sheet.\n\
         2. On a fresh Windows PC with SAKRYPT installed, open Key Guardian -> Restore.\n\
         3. Select the .sakkey file and enter your Backup Passphrase (or unlock\n\
            via the Trusted Recovery Contact above if passphrase was forgotten).\n\
         4. Verify restored fingerprint matches: {}\n\
         ========================================================================\n",
        doc.identity_name,
        doc.identity_fingerprint,
        doc.backed_up_at,
        output_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("identity.sakkey"),
        file_sha256_hex,
        doc.argon_params.m_cost_kib,
        doc.argon_params.t_cost,
        doc.argon_params.p_cost,
        rec_line,
        doc.identity_fingerprint
    )
}

fn parse_sakkey(path: &Path) -> SakResult<SakKeyBackupFile> {
    let raw = std::fs::read_to_string(path)?;
    let parsed: SakKeyBackupFile = serde_json::from_str(&raw).map_err(|_| {
        SakError::new(
            SakErrorCode::EInvalidInput,
            "Selected file is not valid .sakkey backup JSON.",
        )
    })?;
    if parsed.schema != "SAKRYPT-SAKKEY-V1" {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Unsupported .sakkey backup schema.",
        ));
    }
    Ok(parsed)
}

/// Inspects a `.sakkey` file safely and detects whether a local SAK ID matches the recovery slot.
///
/// # Errors
///
/// Returns [`SakError`] on unreadable or corrupt backup files.
pub fn preview_sakkey_backup(mgr: &IdentityManager, path: &Path) -> SakResult<SakKeyPreview> {
    let doc = parse_sakkey(path)?;
    let matching_local = match &doc.recovery_recipient_slot {
        Some(slot) => mgr
            .list_identities(true)?
            .into_iter()
            .find(|i| {
                i.fingerprint
                    .eq_ignore_ascii_case(&slot.recipient_fingerprint)
            })
            .map(|i| i.id),
        None => None,
    };

    Ok(SakKeyPreview {
        identity_name: doc.identity_name,
        identity_fingerprint: doc.identity_fingerprint,
        backed_up_at: doc.backed_up_at,
        has_recovery_recipient: doc.recovery_recipient_slot.is_some(),
        recovery_recipient_fingerprint: doc
            .recovery_recipient_slot
            .as_ref()
            .map(|r| r.recipient_fingerprint.clone()),
        recovery_recipient_name: doc
            .recovery_recipient_slot
            .as_ref()
            .map(|r| r.recipient_name.clone()),
        matching_local_recovery_id: matching_local,
    })
}

/// Restores a backed-up SAK ID from a `.sakkey` file using either `backup_passphrase`
/// OR `recovery_identity_id` (if a trusted recovery contact holds the private key),
/// re-wrapping the restored private seeds under the local Windows account's DPAPI!
///
/// # Errors
///
/// Returns [`SakErrorCode::EAuthFailed`] if credentials fail, or [`SakError`] on storage error.
pub fn restore_identity_from_sakkey(
    mgr: &IdentityManager,
    backup_path: &Path,
    backup_passphrase: Option<&str>,
    recovery_identity_id: Option<&str>,
    recovery_identity_passphrase: Option<&str>,
    local_passphrase: Option<&str>,
    override_name: Option<&str>,
) -> SakResult<SakIdentitySummary> {
    let doc = parse_sakkey(backup_path)?;
    let nonce_vec = B64
        .decode(&doc.nonce_b64)
        .map_err(|_| SakError::new(SakErrorCode::EInvalidInput, "Corrupt nonce in .sakkey."))?;
    let nonce_24: [u8; 24] = nonce_vec
        .try_into()
        .map_err(|_| SakError::new(SakErrorCode::EInvalidInput, "Invalid nonce size."))?;

    let mut ctx_nonce = [0u8; 16];
    ctx_nonce.copy_from_slice(&nonce_24[..16]);

    let cek: Zeroizing<[u8; 32]> = if let Some(pw) = backup_passphrase.filter(|s| !s.is_empty()) {
        let salt_vec = B64
            .decode(&doc.argon_salt_b64)
            .map_err(|_| SakError::new(SakErrorCode::EInvalidInput, "Corrupt Argon2 salt."))?;
        let wrapped_vec = B64
            .decode(&doc.wrapped_cek_passphrase_b64)
            .map_err(|_| SakError::new(SakErrorCode::EInvalidInput, "Corrupt wrapped key."))?;
        let wrapped: [u8; WRAPPED_KEY_LEN] = wrapped_vec
            .try_into()
            .map_err(|_| SakError::new(SakErrorCode::EInvalidInput, "Invalid wrapped CEK size."))?;

        let master = derive_argon2id_key(pw.as_bytes(), &salt_vec, doc.argon_params)?;
        let kek_pw = hkdf_sha256_32(Some(&ctx_nonce), &*master, INFO_BACKUP_KEK)?;
        unwrap_cek(&kek_pw, &wrapped)?
    } else if let Some(rec_id) = recovery_identity_id.filter(|s| !s.trim().is_empty()) {
        let slot = doc.recovery_recipient_slot.as_ref().ok_or_else(|| {
            SakError::new(
                SakErrorCode::EKeyIneligible,
                "This .sakkey backup has no recovery recipient slot; supply the backup passphrase instead.",
            )
        })?;
        let rec_seeds = mgr.load_identity_seeds(rec_id, recovery_identity_passphrase)?;
        kem_decapsulate_and_unwrap(&rec_seeds.kem_seed, &slot.kem_envelope, &ctx_nonce)?
    } else {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Provide the backup passphrase or select the eligible recovery SAK ID.",
        ));
    };

    let framed = B64
        .decode(&doc.ciphertext_b64)
        .map_err(|_| SakError::new(SakErrorCode::EInvalidInput, "Corrupt backup ciphertext."))?;
    if framed.len() < STREAM_HEADER_LEN + STREAM_ABYTES {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Backup ciphertext is truncated.",
        ));
    }
    let (hdr_slice, ct_slice) = framed.split_at(STREAM_HEADER_LEN);
    let mut hdr = [0u8; STREAM_HEADER_LEN];
    hdr.copy_from_slice(hdr_slice);
    let mut pull = SecretStreamPull::init(&hdr, &cek);
    let mut aad = Vec::with_capacity(41);
    aad.extend_from_slice(b"SAKRYPT-SAKKEY-V1");
    aad.extend_from_slice(&nonce_24);
    let mut pt_buf = Zeroizing::new(vec![0u8; ct_slice.len()]);
    let (pt_len, _) = pull.pull_into(ct_slice, &mut pt_buf, Some(&aad))?;
    let payload: BackupSecretPayload = serde_json::from_slice(&pt_buf[..pt_len]).map_err(|_| {
        SakError::new(
            SakErrorCode::EAuthFailed,
            "Backup decrypted to malformed payload.",
        )
    })?;

    let kem_seed: [u8; MLKEM1024_SEED_LEN] = B64
        .decode(&payload.kem_seed_b64)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| SakError::new(SakErrorCode::EAuthFailed, "Invalid restored KEM seed."))?;
    let dsa_seed: [u8; MLDSA87_SEED_LEN] = B64
        .decode(&payload.dsa_seed_b64)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| SakError::new(SakErrorCode::EAuthFailed, "Invalid restored DSA seed."))?;
    let internal_id: [u8; 16] = B64
        .decode(&payload.internal_id_b64)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| SakError::new(SakErrorCode::EAuthFailed, "Invalid restored identity ID."))?;

    let seeds = IdentitySecretSeeds {
        kem_seed,
        dsa_seed,
        internal_id,
    };
    let derived_fp = seeds.public_bundle()?.fingerprint_hex()?;
    if !derived_fp.eq_ignore_ascii_case(&doc.identity_fingerprint) {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Restored private seeds do not match the backup fingerprint.",
        ));
    }

    let final_name = override_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&doc.identity_name);

    let restored = mgr.restore_identity_seeds(
        final_name,
        doc.identity_note.as_deref(),
        seeds,
        local_passphrase,
    )?;
    mgr.db()
        .mark_identity_backed_up(&restored.id, "restored", &doc.backed_up_at, None)?;
    Ok(restored)
}
