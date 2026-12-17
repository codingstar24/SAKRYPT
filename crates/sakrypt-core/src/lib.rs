//! SAKRYPT cryptographic engine and container core (`crates/sakrypt-core`).
//!
//! All post-quantum cryptography, symmetric streaming encryption, private key
//! storage protection, `.sak` / `.sakvault` containers, and local metadata
//! persistence reside strictly inside this crate.

pub mod container;
pub mod db;
pub mod dpapi;
pub mod envelope;
pub mod error;
pub mod guardian;
pub mod identity;
pub mod kdf;
pub mod lab_bench;
pub mod ops;
pub mod pqc;
pub mod sakpub;
pub mod signatures;
pub mod stream;
pub mod vault;

use std::path::{Path, PathBuf};

pub use error::{SakError, SakErrorCode, SakResult};
use serde::{Deserialize, Serialize};
pub use zeroize::Zeroizing;

/// Active production cryptographic profile identifier (§8.1).
pub const PRODUCTION_PROFILE_ID: &str = "PQ1";

/// Honest experimental audit notice surfaced in the UI and documentation (§11, §27).
pub const UN_AUDITED_NOTICE: &str =
    "Experimental software — not yet independently audited. Never claim absolute security.";

/// Runtime environment summary returned to the desktop shell.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemRuntimeInfo {
    /// Semantic version of SAKRYPT.
    pub app_version: String,
    /// Active production cryptographic profile.
    pub profile_id: String,
    /// Target OS and architecture string.
    pub platform: String,
    /// Whether portable USB mode (`sakrypt.portable` marker beside executable) is active.
    pub portable_mode: bool,
    /// Active local data directory path.
    pub data_dir: String,
    /// Active local diagnostic log directory path.
    pub logs_dir: String,
    /// Constant confirming offline-only mode is enforced.
    pub offline_enforced: bool,
    /// Honest audit status notice.
    pub audited_notice: String,
}

/// Builds a [`SystemRuntimeInfo`] snapshot for the active data root.
#[must_use]
pub fn runtime_info(data_dir: &Path, portable_mode: bool) -> SystemRuntimeInfo {
    let logs_dir = data_dir.join("logs");
    SystemRuntimeInfo {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        profile_id: PRODUCTION_PROFILE_ID.to_string(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        portable_mode,
        data_dir: data_dir.display().to_string(),
        logs_dir: logs_dir.display().to_string(),
        offline_enforced: true,
        audited_notice: UN_AUDITED_NOTICE.to_string(),
    }
}

/// Sweeps stale `.sak.tmp` and `.sakvault.tmp` staging files in `dir` left behind
/// by an interrupted operation (§8.6, §5 P12).
///
/// Returns the count of cleaned temporary artifacts.
///
/// # Errors
///
/// Returns [`SakErrorCode::EIo`] if directory traversal or removal fails.
pub fn sweep_stale_temp_files(dir: &Path) -> SakResult<usize> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut removed = 0usize;
    let entries = std::fs::read_dir(dir)?;
    for entry_res in entries {
        let entry = entry_res?;
        let path: PathBuf = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && (name.ends_with(".sak.tmp") || name.ends_with(".sakvault.tmp"))
        {
            std::fs::remove_file(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Returns `(current_working_set_bytes, peak_working_set_bytes)` for the active process (§5 P3/P4).
#[cfg(windows)]
#[allow(unsafe_code)]
#[must_use]
pub fn current_process_memory_bytes() -> (u64, u64) {
    use std::mem::size_of;
    use windows::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::GetCurrentProcess;

    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    let cb = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS>()).unwrap_or(0);
    counters.cb = cb;
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle to the calling process and
    // `counters` points to valid initialized stack storage of size `cb` bytes.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &raw mut counters, cb) };
    if ok.as_bool() {
        (
            counters.WorkingSetSize as u64,
            counters.PeakWorkingSetSize as u64,
        )
    } else {
        (0, 0)
    }
}

/// Non-Windows fallback returning `(0, 0)`.
#[cfg(not(windows))]
#[must_use]
pub fn current_process_memory_bytes() -> (u64, u64) {
    (0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_info_reports_offline_and_pq1() {
        let info = runtime_info(Path::new("C:\\Users\\test\\sakrypt"), false);
        assert_eq!(info.profile_id, "PQ1");
        assert!(info.offline_enforced);
        assert!(!info.portable_mode);
    }

    #[test]
    fn sweep_stale_temp_files_removes_only_tmp_artifacts() {
        let dir = std::env::temp_dir().join(format!("sakrypt_sweep_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());

        let keep = dir.join("keep.sak");
        let tmp1 = dir.join("broken.sak.tmp");
        let tmp2 = dir.join("vault.sakvault.tmp");
        assert!(std::fs::write(&keep, b"valid").is_ok());
        assert!(std::fs::write(&tmp1, b"partial").is_ok());
        assert!(std::fs::write(&tmp2, b"partial").is_ok());

        let count = sweep_stale_temp_files(&dir);
        assert_eq!(count, Ok(2));
        assert!(keep.exists());
        assert!(!tmp1.exists());
        assert!(!tmp2.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
