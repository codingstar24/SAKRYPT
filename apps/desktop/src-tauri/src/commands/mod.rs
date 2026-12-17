//! Thin Tauri command wrappers delegating all logic to `sakrypt-core`.

use sakrypt_core::{SakError, SystemRuntimeInfo};
use tauri::{Emitter, State, WebviewWindow};

use crate::state::AppState;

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
        .map_err(|e| SakError::new(sakrypt_core::SakErrorCode::EInternal, e.to_string()))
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
        .map_err(|e| SakError::new(sakrypt_core::SakErrorCode::EInternal, e.to_string()))
}
