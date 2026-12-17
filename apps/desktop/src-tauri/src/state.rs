//! Runtime state held by the Tauri desktop host.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use sakrypt_core::identity::IdentityManager;
use sakrypt_core::{SakError, SakErrorCode, SakResult, Zeroizing};

/// Shared application state managed by Tauri.
pub struct AppState {
    /// Resolved local data directory (portable dir or OS AppData).
    pub data_dir: PathBuf,
    /// True when running beside a `sakrypt.portable` marker file.
    pub portable_mode: bool,
    /// Minimize-to-tray preference cached in memory for window close events.
    pub minimize_to_tray: AtomicBool,
    /// Synchronized handle to the local SQLite + DPAPI identity/contact manager.
    identity_mgr: Mutex<IdentityManager>,
    /// Active streaming job cancellation tokens keyed by `jobId`.
    active_jobs: Mutex<HashMap<String, Arc<AtomicBool>>>,
    /// In-memory zeroized CEKs for currently unlocked `.sakvault` containers.
    unlocked_vaults: Mutex<HashMap<String, Zeroizing<[u8; 32]>>>,
}

impl AppState {
    /// Initializes [`AppState`] with the resolved data root and portable flag.
    ///
    /// # Errors
    ///
    /// Returns [`SakError`] if SQLite or DPAPI directories cannot be initialized.
    pub fn new(data_dir: PathBuf, portable_mode: bool) -> SakResult<Self> {
        let mgr = IdentityManager::open(&data_dir)?;
        let initial_tray =
            sakrypt_core::ops::load_settings(mgr.db()).is_ok_and(|s| s.minimize_to_tray_on_close);
        Ok(Self {
            data_dir,
            portable_mode,
            minimize_to_tray: AtomicBool::new(initial_tray),
            identity_mgr: Mutex::new(mgr),
            active_jobs: Mutex::new(HashMap::new()),
            unlocked_vaults: Mutex::new(HashMap::new()),
        })
    }

    /// Executes a closure against the locked [`IdentityManager`].
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EInternal`] if the mutex is poisoned.
    pub fn with_identity_mgr<T>(
        &self,
        f: impl FnOnce(&IdentityManager) -> SakResult<T>,
    ) -> SakResult<T> {
        let guard = self.identity_mgr.lock().map_err(|_| {
            SakError::new(
                SakErrorCode::EInternal,
                "Identity store lock could not be acquired.",
            )
        })?;
        f(&guard)
    }

    /// Registers a background job cancellation token under `job_id`.
    pub fn register_job(&self, job_id: &str) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut map) = self.active_jobs.lock() {
            map.insert(job_id.to_string(), Arc::clone(&flag));
        }
        flag
    }

    /// Removes a completed job cancellation handle.
    pub fn finish_job(&self, job_id: &str) {
        if let Ok(mut map) = self.active_jobs.lock() {
            map.remove(job_id);
        }
    }

    /// Signals cooperative cancellation on a running job, returning true if found.
    #[must_use]
    pub fn cancel_job(&self, job_id: &str) -> bool {
        if let Ok(map) = self.active_jobs.lock()
            && let Some(flag) = map.get(job_id)
        {
            flag.store(true, Ordering::SeqCst);
            return true;
        }
        false
    }

    /// Stores an unlocked vault CEK in RAM (`Zeroizing`).
    pub fn insert_unlocked_vault(&self, vault_id: &str, cek: Zeroizing<[u8; 32]>) {
        if let Ok(mut map) = self.unlocked_vaults.lock() {
            map.insert(vault_id.to_string(), cek);
        }
    }

    /// Reads an unlocked vault CEK copy if currently unlocked.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EVaultLocked`] if vault is locked.
    pub fn get_vault_cek(&self, vault_id: &str) -> SakResult<Zeroizing<[u8; 32]>> {
        let guard = self
            .unlocked_vaults
            .lock()
            .map_err(|_| SakError::new(SakErrorCode::EInternal, "Vault lock state poisoned."))?;
        guard.get(vault_id).cloned().ok_or_else(|| {
            SakError::new(
                SakErrorCode::EVaultLocked,
                "Vault is locked. Unlock it with your vault passphrase first.",
            )
        })
    }

    /// Locks and zeroizes one vault's in-memory CEK.
    pub fn lock_vault(&self, vault_id: &str) {
        if let Ok(mut map) = self.unlocked_vaults.lock() {
            map.remove(vault_id);
        }
    }

    /// Locks and zeroizes ALL unlocked vault CEKs immediately (`Ctrl+L` or auto-lock).
    pub fn lock_all_vaults(&self) {
        if let Ok(mut map) = self.unlocked_vaults.lock() {
            map.clear();
        }
    }

    /// Returns set of currently unlocked vault IDs.
    #[must_use]
    pub fn unlocked_vault_ids(&self) -> HashSet<String> {
        self.unlocked_vaults
            .lock()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Reads whether closing the window should hide to the system tray.
    #[must_use]
    pub fn should_minimize_to_tray(&self) -> bool {
        self.minimize_to_tray.load(Ordering::Relaxed)
    }

    /// Updates the in-memory minimize-to-tray preference.
    pub fn set_minimize_to_tray(&self, enabled: bool) {
        self.minimize_to_tray.store(enabled, Ordering::Relaxed);
    }
}
