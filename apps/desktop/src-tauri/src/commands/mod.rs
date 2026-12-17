//! Thin Tauri command wrappers delegating all logic to `sakrypt-core`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use sakrypt_core::container::{
    DecryptContainerParams, EncryptContainerParams, JobProgressSnapshot, OverwritePolicy,
    PackageInspection, PrivacyPaddingBucket, decrypt_container, encrypt_to_container,
    inspect_package,
};
use sakrypt_core::db::OperationRow;
use sakrypt_core::identity::{ContactRecord, ImportContactOutcome, SakIdentitySummary};
use sakrypt_core::kdf::ArgonPreset;
use sakrypt_core::ops::{
    AppSettingsDto, InputPathSummary, OfflineUpdateCheckResult, build_sanitized_diagnostics,
    inspect_input_paths, load_settings, record_operation_if_enabled, reset_app_storage,
    save_settings, verify_offline_update_package,
};
use sakrypt_core::pqc::{IdentitySecretSeeds, PublicBundle};
use sakrypt_core::signatures::{
    SakSigFile, SignatureVerificationResult, format_verification_report, sign_file_detached,
    verify_embedded_sak_signature, verify_file_detached,
};
use sakrypt_core::{SakError, SakErrorCode, SystemRuntimeInfo, Zeroizing};
use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager, State, WebviewWindow};

use crate::state::AppState;

static JOB_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_job_id(prefix: &str) -> String {
    let seq = JOB_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}_{seq}")
}

/// Serialized public identity export formats returned to the UI.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportIdentityBundles {
    /// Canonical `.sakpub` JSON text.
    pub sakpub_json: String,
    /// Compressed `SAKPUBZ1:...` bundle for QR transport.
    pub qr_payload: String,
    /// Canonical 64-char SHA-256 fingerprint.
    pub fingerprint: String,
    /// Identity display name.
    pub name: String,
}

/// IPC payload matching `@sakrypt/shared` `EncryptRequestSchema`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptRequestDto {
    /// Selected input file/folder paths.
    pub input_paths: Vec<String>,
    /// Final destination `.sak` path.
    pub output_path: String,
    /// `"personal" | "recipient" | "password"`.
    pub mode: String,
    /// Self identity ID if personal or includeSelf.
    pub identity_id: Option<String>,
    /// Optional passphrase unlocking `identity_id`.
    pub identity_passphrase: Option<String>,
    /// Target contact IDs for recipient mode.
    pub recipient_contact_ids: Vec<String>,
    /// Include sender in recipient list.
    pub include_self: bool,
    /// Password-mode passphrase.
    pub password: Option<String>,
    /// `"fast" | "standard" | "paranoid"`.
    pub argon_preset: String,
    /// Optional signer identity ID (`ML-DSA-87`).
    pub signer_identity_id: Option<String>,
    /// Optional passphrase unlocking signer identity.
    pub signer_passphrase: Option<String>,
    /// Privacy Mode toggle.
    pub privacy_mode: bool,
    /// Padding bucket (`"none" | "64kb" | "1mb" | "16mb" | "pow2"`).
    pub padding_bucket: String,
    /// Streaming chunk size in MiB.
    #[serde(rename = "chunkSizeMiB")]
    pub chunk_size_mib: u32,
}

/// IPC payload matching `@sakrypt/shared` `DecryptRequestSchema`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptRequestDto {
    /// Source `.sak` package path.
    pub package_path: String,
    /// Target extraction directory.
    pub output_dir: String,
    /// Local SAK ID to unlock (if recipient/personal).
    pub identity_id: Option<String>,
    /// Passphrase unlocking `identity_id` if protected.
    pub identity_passphrase: Option<String>,
    /// Password for password-mode `.sak` container.
    pub password: Option<String>,
    /// `"rename" | "prompt" | "skip"`.
    pub overwrite_policy: String,
}

/// Returns offline runtime metadata and active cryptographic profile info.
#[tauri::command]
pub fn get_runtime_info(state: State<'_, AppState>) -> SystemRuntimeInfo {
    sakrypt_core::runtime_info(&state.data_dir, state.portable_mode)
}

/// Sweeps any stale `.sak.tmp` or `.sakvault.tmp` staging files in the app staging folder.
#[tauri::command]
pub fn sweep_temp_files(state: State<'_, AppState>) -> Result<usize, SakError> {
    let staging = state.data_dir.join("staging");
    let count = sakrypt_core::sweep_stale_temp_files(&staging)?;
    let dirs = sakrypt_core::container::sweep_decrypt_staging_dirs(&staging);
    Ok(count + dirs)
}

/// Toggles native window decorations as a graceful fallback for custom titlebars.
#[tauri::command]
pub fn set_native_frame(window: WebviewWindow, enabled: bool) -> Result<(), SakError> {
    window
        .set_decorations(enabled)
        .map_err(|e| SakError::new(SakErrorCode::EInternal, e.to_string()))
}

/// Updates the cached minimize-to-tray behavior.
#[tauri::command]
pub fn set_minimize_to_tray(state: State<'_, AppState>, enabled: bool) {
    state.set_minimize_to_tray(enabled);
}

/// Locks all active vaults and broadcasts a lock event to the frontend.
#[tauri::command]
pub fn lock_all_vaults(app: tauri::AppHandle) -> Result<(), SakError> {
    app.emit("sakrypt://vaults-locked", ())
        .map_err(|e| SakError::new(SakErrorCode::EInternal, e.to_string()))
}

/// Lists all local SAK IDs.
#[tauri::command]
pub fn list_identities(
    state: State<'_, AppState>,
    include_archived: bool,
) -> Result<Vec<SakIdentitySummary>, SakError> {
    state.with_identity_mgr(|mgr| mgr.list_identities(include_archived))
}

/// Generates a new SAK ID with separate ML-KEM-1024 & ML-DSA-87 keypairs protected by DPAPI.
#[tauri::command]
pub fn create_identity(
    state: State<'_, AppState>,
    name: String,
    note: Option<String>,
    passphrase: Option<String>,
) -> Result<SakIdentitySummary, SakError> {
    state
        .with_identity_mgr(|mgr| mgr.create_identity(&name, note.as_deref(), passphrase.as_deref()))
}

/// Renames a local SAK ID.
#[tauri::command]
pub fn rename_identity(
    state: State<'_, AppState>,
    id: String,
    new_name: String,
) -> Result<SakIdentitySummary, SakError> {
    state.with_identity_mgr(|mgr| mgr.rename_identity(&id, &new_name))
}

/// Soft-archives or unarchives a local SAK ID.
#[tauri::command]
pub fn set_identity_archived(
    state: State<'_, AppState>,
    id: String,
    archived: bool,
) -> Result<SakIdentitySummary, SakError> {
    state.with_identity_mgr(|mgr| mgr.set_identity_archived(&id, archived))
}

/// Permanently deletes a local SAK ID after verifying exact typed name confirmation.
#[tauri::command]
pub fn delete_identity(
    state: State<'_, AppState>,
    id: String,
    confirm_name: String,
) -> Result<(), SakError> {
    state.with_identity_mgr(|mgr| mgr.delete_identity(&id, &confirm_name))
}

/// Exports canonical `.sakpub` JSON and compressed QR payload for a local SAK ID.
#[tauri::command]
pub fn export_identity_bundles(
    state: State<'_, AppState>,
    id: String,
) -> Result<ExportIdentityBundles, SakError> {
    state.with_identity_mgr(|mgr| {
        let env = mgr.export_identity_sakpub(&id)?;
        let sakpub_json = env.to_sakpub_json()?;
        let qr_payload = env.to_compact_qr_payload()?;
        Ok(ExportIdentityBundles {
            sakpub_json,
            qr_payload,
            fingerprint: env.fingerprint,
            name: env.name,
        })
    })
}

/// Writes a canonical `.sakpub` public identity file to a user-selected path.
#[tauri::command]
pub fn export_identity_to_file(
    state: State<'_, AppState>,
    id: String,
    output_path: String,
) -> Result<(), SakError> {
    let json = state.with_identity_mgr(|mgr| mgr.export_identity_sakpub(&id)?.to_sakpub_json())?;
    std::fs::write(&output_path, json)?;
    Ok(())
}

/// Lists all imported public recipient contacts.
#[tauri::command]
pub fn list_contacts(state: State<'_, AppState>) -> Result<Vec<ContactRecord>, SakError> {
    state.with_identity_mgr(sakrypt_core::identity::IdentityManager::list_contacts)
}

/// Imports a public contact from `.sakpub` JSON or `SAKPUBZ1:` compact QR text.
#[tauri::command]
pub fn import_contact_bundle(
    state: State<'_, AppState>,
    raw_bundle: String,
) -> Result<ImportContactOutcome, SakError> {
    state.with_identity_mgr(|mgr| mgr.import_contact(&raw_bundle))
}

/// Imports a public contact directly from a user-selected `.sakpub` file path.
#[tauri::command]
pub fn import_contact_from_file(
    state: State<'_, AppState>,
    file_path: String,
) -> Result<ImportContactOutcome, SakError> {
    let raw = std::fs::read_to_string(&file_path)?;
    state.with_identity_mgr(|mgr| mgr.import_contact(&raw))
}

/// Marks a contact's fingerprint as explicitly verified by the user.
#[tauri::command]
pub fn verify_contact(
    state: State<'_, AppState>,
    contact_id: String,
) -> Result<ContactRecord, SakError> {
    state.with_identity_mgr(|mgr| mgr.verify_contact(&contact_id))
}

/// Updates tags, note, and optional display name on an imported contact.
#[tauri::command]
pub fn update_contact_meta(
    state: State<'_, AppState>,
    contact_id: String,
    name: Option<String>,
    tags: Vec<String>,
    note: Option<String>,
) -> Result<ContactRecord, SakError> {
    state.with_identity_mgr(|mgr| {
        mgr.update_contact_meta(&contact_id, name.as_deref(), &tags, note.as_deref())
    })
}

/// Deletes an imported contact.
#[tauri::command]
pub fn delete_contact(state: State<'_, AppState>, contact_id: String) -> Result<(), SakError> {
    state.with_identity_mgr(|mgr| mgr.delete_contact(&contact_id))
}

// ============================================================================
// Phase 5: Encrypt / Decrypt Jobs, Inspection, Signatures, Settings & History
// ============================================================================

/// Summarizes dropped/selected files and folders before encryption.
#[tauri::command]
pub fn inspect_inputs_cmd(paths: Vec<String>) -> Result<Vec<InputPathSummary>, SakError> {
    let path_bufs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    inspect_input_paths(&path_bufs)
}

/// Inspects a `.sak` package header and matches eligible local SAK IDs without unlocking secrets.
#[tauri::command]
pub fn inspect_package_cmd(
    state: State<'_, AppState>,
    package_path: String,
) -> Result<PackageInspection, SakError> {
    state
        .with_identity_mgr(|mgr| inspect_package(PathBuf::from(&package_path).as_path(), Some(mgr)))
}

fn parse_argon_preset(raw: &str) -> ArgonPreset {
    match raw {
        "fast" => ArgonPreset::Fast,
        "paranoid" => ArgonPreset::Paranoid,
        _ => ArgonPreset::Standard,
    }
}

fn parse_padding_bucket(raw: &str) -> PrivacyPaddingBucket {
    match raw {
        "64kb" => PrivacyPaddingBucket::Kb64,
        "1mb" => PrivacyPaddingBucket::Mb1,
        "16mb" => PrivacyPaddingBucket::Mb16,
        "pow2" => PrivacyPaddingBucket::Pow2,
        _ => PrivacyPaddingBucket::None,
    }
}

/// Starts an asynchronous streaming encryption job and emits `sakrypt://job-progress` events (<= 10 Hz).
#[tauri::command]
pub fn start_encrypt_job(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    request: EncryptRequestDto,
) -> Result<String, SakError> {
    let (self_identity, recipients, signer) = state.with_identity_mgr(|mgr| {
        let self_id = if request.mode == "personal"
            || (request.mode == "recipient" && request.include_self)
        {
            let id = request.identity_id.as_deref().ok_or_else(|| {
                SakError::new(SakErrorCode::EInvalidInput, "Select a local SAK ID first.")
            })?;
            let seeds = mgr.load_identity_seeds(id, request.identity_passphrase.as_deref())?;
            let bundle = seeds.public_bundle()?;
            let summary = mgr
                .list_identities(true)?
                .into_iter()
                .find(|x| x.id == id)
                .ok_or_else(|| SakError::new(SakErrorCode::ENotFound, "Local SAK ID not found."))?;
            Some((summary.name, bundle))
        } else {
            None
        };

        let mut target_recipients: Vec<(String, PublicBundle)> = Vec::new();
        if request.mode == "recipient" {
            for cid in &request.recipient_contact_ids {
                target_recipients.push(mgr.load_contact_public_bundle(cid)?);
            }
        }

        let signer_tuple = if let Some(sig_id) = request.signer_identity_id.as_deref() {
            let pass = request
                .signer_passphrase
                .as_deref()
                .or(request.identity_passphrase.as_deref());
            let sig_seeds = mgr.load_identity_seeds(sig_id, pass)?;
            let sig_fp = sig_seeds.public_bundle()?.fingerprint_hex()?;
            Some((sig_seeds, sig_fp))
        } else {
            None
        };

        Ok((self_id, target_recipients, signer_tuple))
    })?;

    let job_id = next_job_id("enc");
    let cancel_flag = state.register_job(&job_id);
    let params = EncryptContainerParams {
        input_paths: request.input_paths.into_iter().map(PathBuf::from).collect(),
        output_path: PathBuf::from(&request.output_path),
        mode: request.mode.clone(),
        self_identity,
        recipients,
        password: request.password.map(Zeroizing::new),
        argon_preset: parse_argon_preset(&request.argon_preset),
        signer,
        privacy_mode: request.privacy_mode,
        padding_bucket: parse_padding_bucket(&request.padding_bucket),
        chunk_size_mib: request.chunk_size_mib,
    };

    let job_id_thread = job_id.clone();
    let app_handle = app;
    let privacy = request.privacy_mode;
    let mode_label = request.mode;

    std::thread::spawn(move || {
        let emit_cb = |snap: JobProgressSnapshot| {
            let _ = app_handle.emit("sakrypt://job-progress", &snap);
        };
        let res = encrypt_to_container(&params, &job_id_thread, &cancel_flag, emit_cb);
        let st = app_handle.state::<AppState>();
        st.finish_job(&job_id_thread);

        match res {
            Ok((_out_path, bytes, _warnings)) => {
                let _ = st.with_identity_mgr(|mgr| {
                    record_operation_if_enabled(
                        mgr.db(),
                        "encrypt",
                        bytes,
                        "success",
                        privacy,
                        &format!("Encrypted {mode_label} package ({bytes} B)"),
                    );
                    Ok(())
                });
            }
            Err(err) => {
                let phase = if err.code == SakErrorCode::ECancelled {
                    "cancelled"
                } else {
                    "failed"
                };
                let outcome = if err.code == SakErrorCode::ECancelled {
                    "cancelled"
                } else {
                    "failed"
                };
                let _ = app_handle.emit(
                    "sakrypt://job-progress",
                    JobProgressSnapshot {
                        job_id: job_id_thread.clone(),
                        kind: "encrypt".to_string(),
                        phase: phase.to_string(),
                        bytes_done: 0,
                        bytes_total: 0,
                        files_done: 0,
                        files_total: 0,
                        current_file: None,
                        speed_bps: 0.0,
                        eta_ms: 0,
                        error_message: Some(err.message),
                        warnings: Vec::new(),
                        signature_outcome: None,
                        signer_display_name: None,
                        signer_fingerprint: None,
                        output_path: None,
                    },
                );
                let _ = st.with_identity_mgr(|mgr| {
                    record_operation_if_enabled(
                        mgr.db(),
                        "encrypt",
                        0,
                        outcome,
                        privacy,
                        &format!("Encryption {outcome}"),
                    );
                    Ok(())
                });
            }
        }
    });

    Ok(job_id)
}

/// Starts an asynchronous streaming decryption job emitting `sakrypt://job-progress` events (<= 10 Hz).
#[tauri::command]
pub fn start_decrypt_job(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    request: DecryptRequestDto,
) -> Result<String, SakError> {
    let identity_seeds: Option<IdentitySecretSeeds> =
        if let Some(id) = request.identity_id.as_deref() {
            Some(state.with_identity_mgr(|mgr| {
                mgr.load_identity_seeds(id, request.identity_passphrase.as_deref())
            })?)
        } else {
            None
        };

    let overwrite_policy = if request.overwrite_policy == "skip" {
        OverwritePolicy::Skip
    } else {
        OverwritePolicy::Rename
    };

    let job_id = next_job_id("dec");
    let cancel_flag = state.register_job(&job_id);
    let params = DecryptContainerParams {
        package_path: PathBuf::from(&request.package_path),
        output_dir: PathBuf::from(&request.output_dir),
        identity: identity_seeds,
        password: request.password.map(Zeroizing::new),
        overwrite_policy,
    };

    let job_id_thread = job_id.clone();
    let app_handle = app;

    std::thread::spawn(move || {
        // Resolve manager strictly via fresh DB handle per thread or inspect/verify trust cleanly without holding Mutex during full disk stream!
        let st = app_handle.state::<AppState>();
        let data_dir = st.data_dir.clone();
        let mgr_res = sakrypt_core::identity::IdentityManager::open(&data_dir);
        let mgr_opt = mgr_res.as_ref().ok();

        let emit_cb = |snap: JobProgressSnapshot| {
            let _ = app_handle.emit("sakrypt://job-progress", &snap);
        };
        let res = decrypt_container(&params, mgr_opt, &job_id_thread, &cancel_flag, emit_cb);
        drop(mgr_res);

        st.finish_job(&job_id_thread);
        match res {
            Ok(outcome) => {
                let _ = st.with_identity_mgr(|mgr| {
                    record_operation_if_enabled(
                        mgr.db(),
                        "decrypt",
                        outcome.bytes_restored,
                        "success",
                        false,
                        &format!("Restored {} file(s)", outcome.files_restored),
                    );
                    Ok(())
                });
            }
            Err(err) => {
                let phase = if err.code == SakErrorCode::ECancelled {
                    "cancelled"
                } else {
                    "failed"
                };
                let outcome = if err.code == SakErrorCode::ECancelled {
                    "cancelled"
                } else {
                    "failed"
                };
                let _ = app_handle.emit(
                    "sakrypt://job-progress",
                    JobProgressSnapshot {
                        job_id: job_id_thread.clone(),
                        kind: "decrypt".to_string(),
                        phase: phase.to_string(),
                        bytes_done: 0,
                        bytes_total: 0,
                        files_done: 0,
                        files_total: 0,
                        current_file: None,
                        speed_bps: 0.0,
                        eta_ms: 0,
                        error_message: Some(err.message),
                        warnings: Vec::new(),
                        signature_outcome: None,
                        signer_display_name: None,
                        signer_fingerprint: None,
                        output_path: None,
                    },
                );
                let _ = st.with_identity_mgr(|mgr| {
                    record_operation_if_enabled(
                        mgr.db(),
                        "decrypt",
                        0,
                        outcome,
                        false,
                        &format!("Decryption {outcome}"),
                    );
                    Ok(())
                });
            }
        }
    });

    Ok(job_id)
}

/// Cancels an active encrypt/decrypt streaming job cleanly.
#[tauri::command]
pub fn cancel_job(state: State<'_, AppState>, job_id: String) -> bool {
    state.cancel_job(&job_id)
}

/// Signs any file producing a detached `.saksig` ML-DSA-87 signature.
#[tauri::command]
pub fn sign_file_detached_cmd(
    state: State<'_, AppState>,
    target_path: String,
    output_sig_path: String,
    identity_id: String,
    passphrase: Option<String>,
) -> Result<SakSigFile, SakError> {
    let (seeds, fp) = state.with_identity_mgr(|mgr| {
        let seeds = mgr.load_identity_seeds(&identity_id, passphrase.as_deref())?;
        let fp = seeds.public_bundle()?.fingerprint_hex()?;
        Ok((seeds, fp))
    })?;
    let sig = sign_file_detached(
        PathBuf::from(&target_path).as_path(),
        PathBuf::from(&output_sig_path).as_path(),
        &seeds,
        &fp,
    )?;
    let _ = state.with_identity_mgr(|mgr| {
        record_operation_if_enabled(
            mgr.db(),
            "sign",
            sig.target_size_bytes,
            "success",
            false,
            &format!("Signed {} (.saksig)", sig.target_file_name),
        );
        Ok(())
    });
    Ok(sig)
}

/// Verifies a detached `.saksig` file against `target_path`.
#[tauri::command]
pub fn verify_file_detached_cmd(
    state: State<'_, AppState>,
    target_path: String,
    sig_path: String,
    expected_fingerprint: Option<String>,
) -> Result<SignatureVerificationResult, SakError> {
    state.with_identity_mgr(|mgr| {
        let res = verify_file_detached(
            PathBuf::from(&target_path).as_path(),
            PathBuf::from(&sig_path).as_path(),
            expected_fingerprint.as_deref(),
            Some(mgr),
        )?;
        let out_str = if matches!(
            res.outcome,
            sakrypt_core::container::SignatureOutcome::ValidVerified
                | sakrypt_core::container::SignatureOutcome::ValidUnverified
        ) {
            "success"
        } else {
            "failed"
        };
        record_operation_if_enabled(
            mgr.db(),
            "verify",
            0,
            out_str,
            false,
            "Verified detached .saksig",
        );
        Ok(res)
    })
}

/// Verifies an embedded signature inside a `.sak` container without needing decryption keys.
#[tauri::command]
pub fn verify_embedded_sak_cmd(
    state: State<'_, AppState>,
    sak_path: String,
    expected_fingerprint: Option<String>,
) -> Result<SignatureVerificationResult, SakError> {
    state.with_identity_mgr(|mgr| {
        verify_embedded_sak_signature(
            PathBuf::from(&sak_path).as_path(),
            expected_fingerprint.as_deref(),
            Some(mgr),
        )
    })
}

/// Formats and saves a plain-text `.saksig.report` verification report.
#[tauri::command]
pub fn export_verification_report_cmd(
    target_label: String,
    result: SignatureVerificationResult,
    output_path: String,
) -> Result<(), SakError> {
    let report = format_verification_report(&target_label, &result);
    std::fs::write(&output_path, report)?;
    Ok(())
}

/// Loads saved application settings from SQLite.
#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<AppSettingsDto, SakError> {
    state.with_identity_mgr(|mgr| load_settings(mgr.db()))
}

/// Persists validated application settings and updates live tray preference.
#[tauri::command]
pub fn save_settings_cmd(
    state: State<'_, AppState>,
    settings: AppSettingsDto,
) -> Result<AppSettingsDto, SakError> {
    let saved = state.with_identity_mgr(|mgr| save_settings(mgr.db(), settings))?;
    state.set_minimize_to_tray(saved.minimize_to_tray_on_close);
    Ok(saved)
}

/// Lists recent sanitized operation history entries.
#[tauri::command]
pub fn list_operations(
    state: State<'_, AppState>,
    limit: usize,
) -> Result<Vec<OperationRow>, SakError> {
    state.with_identity_mgr(|mgr| mgr.db().list_operations(limit))
}

/// Clears all local operation history entries.
#[tauri::command]
pub fn clear_operations(state: State<'_, AppState>) -> Result<(), SakError> {
    state.with_identity_mgr(|mgr| mgr.db().clear_operations())
}

/// Exports a sanitized offline diagnostics JSON bundle without secrets, paths, or PII.
#[tauri::command]
pub fn export_diagnostics_file(
    state: State<'_, AppState>,
    output_path: String,
) -> Result<(), SakError> {
    let json =
        state.with_identity_mgr(|mgr| build_sanitized_diagnostics(mgr, state.portable_mode))?;
    std::fs::write(&output_path, json)?;
    Ok(())
}

/// Verifies a signed offline `.sakupdate` package via the pinned ML-DSA-87 vendor verifying key.
#[tauri::command]
pub fn verify_offline_update_file(
    package_path: String,
) -> Result<OfflineUpdateCheckResult, SakError> {
    verify_offline_update_package(PathBuf::from(&package_path).as_path())
}

/// Wipes all SAKRYPT identities, contacts, history, and settings after exact confirmation phrase.
#[tauri::command]
pub fn reset_app_data(state: State<'_, AppState>, confirmation: String) -> Result<(), SakError> {
    state.with_identity_mgr(|mgr| reset_app_storage(mgr, &confirmation))
}
