//! Runtime state held by the Tauri desktop host.

use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use sakrypt_core::identity::IdentityManager;
use sakrypt_core::{SakError, SakErrorCode, SakResult};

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
}

impl AppState {
    /// Initializes [`AppState`] with the resolved data root and portable flag.
    ///
    /// # Errors
    ///
    /// Returns [`SakError`] if SQLite or DPAPI directories cannot be initialized.
    pub fn new(data_dir: PathBuf, portable_mode: bool) -> SakResult<Self> {
        let mgr = IdentityManager::open(&data_dir)?;
        Ok(Self {
            data_dir,
            portable_mode,
            minimize_to_tray: AtomicBool::new(false),
            identity_mgr: Mutex::new(mgr),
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
