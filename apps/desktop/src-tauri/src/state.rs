//! Runtime state held by the Tauri desktop host.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

/// Shared application state managed by Tauri.
pub struct AppState {
    /// Resolved local data directory (portable dir or OS AppData).
    pub data_dir: PathBuf,
    /// True when running beside a `sakrypt.portable` marker file.
    pub portable_mode: bool,
    /// Minimize-to-tray preference cached in memory for window close events.
    pub minimize_to_tray: AtomicBool,
}

impl AppState {
    /// Initializes [`AppState`] with the resolved data root and portable flag.
    #[must_use]
    pub fn new(data_dir: PathBuf, portable_mode: bool) -> Self {
        Self {
            data_dir,
            portable_mode,
            minimize_to_tray: AtomicBool::new(false),
        }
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
