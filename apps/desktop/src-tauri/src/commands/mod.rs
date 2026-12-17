//! Thin Tauri command wrappers delegating all logic to `sakrypt-core`.

use sakrypt_core::identity::{ContactRecord, ImportContactOutcome, SakIdentitySummary};
use sakrypt_core::{SakError, SakErrorCode, SystemRuntimeInfo};
use serde::Serialize;
use tauri::{Emitter, State, WebviewWindow};

use crate::state::AppState;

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

/// Returns offline runtime metadata and active cryptographic profile info.
#[tauri::command]
pub fn get_runtime_info(state: State<'_, AppState>) -> SystemRuntimeInfo {
    sakrypt_core::runtime_info(&state.data_dir, state.portable_mode)
}

/// Sweeps any stale `.sak.tmp` or `.sakvault.tmp` staging files in the app staging folder.
#[tauri::command]
pub fn sweep_temp_files(state: State<'_, AppState>) -> Result<usize, SakError> {
    let staging = state.data_dir.join("staging");
    sakrypt_core::sweep_stale_temp_files(&staging)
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
