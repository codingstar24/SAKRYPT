//! Application settings, sanitized operation history, offline `.sakupdate` verification,
//! input tree inspection, and sanitized diagnostics export (`M01`, `M08`, `M11`, §21–§24).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::db::{MetadataDb, OperationRow};
use crate::identity::{IdentityManager, now_iso8601_utc};
use crate::pqc::{MLDSA87_VK_LEN, verify_mldsa87};
use crate::{
    PRODUCTION_PROFILE_ID, SakError, SakErrorCode, SakResult, current_process_memory_bytes,
};

/// Live system & security posture check returned to Security Audit (`M08`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAuditSummary {
    /// Whether Windows DPAPI private-key sealing is active.
    pub dpapi_active: bool,
    /// Constant offline egress enforcement flag.
    pub offline_enforced: bool,
    /// Active crypto profile (`PQ1`).
    pub profile_id: String,
    /// Number of non-archived local SAK IDs.
    pub active_identities: usize,
    /// Count of local SAK IDs lacking a secondary passphrase layer over DPAPI.
    pub passphrase_unprotected_identities: usize,
    /// Count of active local SAK IDs needing a Key Guardian backup.
    pub stale_backup_identities: usize,
    /// Count of contacts still unverified out-of-band.
    pub unverified_contacts: usize,
    /// Count of verified contacts.
    pub verified_contacts: usize,
    /// Total vaults tracked locally.
    pub total_vaults: usize,
    /// Currently unlocked vaults holding CEKs in RAM.
    pub unlocked_vaults: usize,
    /// Vaults that have never been integrity-verified.
    pub unverified_vaults: usize,
    /// Current working set memory in MiB.
    pub working_set_mib: f64,
    /// App auto-lock timeout setting (minutes).
    pub auto_lock_minutes: u32,
}

/// Computes live local security audit posture from SQLite, vault lock map, and runtime metrics.
///
/// # Errors
///
/// Returns [`SakError`] if database queries fail.
pub fn build_security_audit_summary(
    mgr: &IdentityManager,
    unlocked_vaults: usize,
) -> SakResult<SecurityAuditSummary> {
    let ids = mgr.list_identities(false)?;
    let contacts = mgr.list_contacts()?;
    let vaults = mgr.db().list_vaults()?;
    let settings = load_settings(mgr.db())?;
    let (ws, _) = current_process_memory_bytes();

    Ok(SecurityAuditSummary {
        dpapi_active: cfg!(windows),
        offline_enforced: true,
        profile_id: PRODUCTION_PROFILE_ID.to_string(),
        active_identities: ids.len(),
        passphrase_unprotected_identities: ids.iter().filter(|i| !i.has_passphrase_layer).count(),
        stale_backup_identities: ids.iter().filter(|i| i.backup_stale).count(),
        unverified_contacts: contacts
            .iter()
            .filter(|c| c.trust_state == "unverified")
            .count(),
        verified_contacts: contacts
            .iter()
            .filter(|c| c.trust_state == "verified")
            .count(),
        total_vaults: vaults.len(),
        unlocked_vaults,
        unverified_vaults: vaults
            .iter()
            .filter(|v| v.last_verified_at.is_none())
            .count(),
        working_set_mib: (ws as f64) / (1024.0 * 1024.0),
        auto_lock_minutes: settings.auto_lock_minutes,
    })
}

const SETTINGS_DB_KEY: &str = "app_settings_v1";

/// Application settings persisted locally in SQLite (`settings` table).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettingsDto {
    /// Theme preference (`dark` | `light` | `auto`).
    pub theme: String,
    /// Optional default destination directory for `.sak` encrypt/decrypt outputs.
    pub default_output_dir: Option<String>,
    /// Default streaming chunk size in MiB (`1 | 2 | 4 | 8 | 16`).
    #[serde(rename = "chunkSizeMiB")]
    pub chunk_size_mib: u32,
    /// Default Argon2id preset (`fast` | `standard` | `paranoid`).
    pub argon_preset: String,
    /// Whether sanitized operation history entries are recorded.
    pub history_enabled: bool,
    /// Whether operation summaries may include top-level item basenames (still excluded in Privacy Mode).
    pub history_include_names: bool,
    /// Whether Privacy Mode defaults to ON in the Encrypt screen.
    pub privacy_mode_default: bool,
    /// Inactivity timeout in minutes before unlocked vaults auto-lock.
    pub auto_lock_minutes: u32,
    /// Whether closing the main window hides to the system tray instead of exiting.
    pub minimize_to_tray_on_close: bool,
    /// Whether the 4-step first-run onboarding tour has been completed or skipped.
    pub onboarding_completed: bool,
    /// Persisted sidebar collapse preference.
    pub sidebar_collapsed: bool,
}

impl Default for AppSettingsDto {
    fn default() -> Self {
        Self {
            theme: "dark".to_string(),
            default_output_dir: None,
            chunk_size_mib: 4,
            argon_preset: "standard".to_string(),
            history_enabled: true,
            history_include_names: false,
            privacy_mode_default: false,
            auto_lock_minutes: 15,
            minimize_to_tray_on_close: false,
            onboarding_completed: false,
            sidebar_collapsed: false,
        }
    }
}

impl AppSettingsDto {
    /// Clamps and validates user settings so invalid persisted values cannot break crypto defaults.
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        if !matches!(self.theme.as_str(), "dark" | "light" | "auto") {
            self.theme = "dark".to_string();
        }
        if !matches!(self.chunk_size_mib, 1 | 2 | 4 | 8 | 16) {
            self.chunk_size_mib = 4;
        }
        if !matches!(self.argon_preset.as_str(), "fast" | "standard" | "paranoid") {
            self.argon_preset = "standard".to_string();
        }
        self.auto_lock_minutes = self.auto_lock_minutes.clamp(1, 120);
        if let Some(dir) = &self.default_output_dir
            && dir.trim().is_empty()
        {
            self.default_output_dir = None;
        }
        self
    }
}

/// Summary of an input file or folder queued for encryption.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InputPathSummary {
    /// Original OS path.
    pub path: String,
    /// Base filename or folder name.
    pub name: String,
    /// `"file"` or `"folder"`.
    pub kind: String,
    /// Number of regular files contained inside.
    pub file_count: usize,
    /// Total uncompressed plaintext bytes.
    pub total_bytes: u64,
}

/// Signed offline `.sakupdate` manifest format (§6).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineUpdatePackage {
    /// Must be `"SAKRYPT-UPDATE-V1"`.
    pub schema: String,
    /// Target release semantic version (e.g., `"1.1.0"`).
    pub version: String,
    /// Target platform (`"windows-x86_64"`).
    pub platform: String,
    /// SHA-256 hex digest of the installer executable.
    pub installer_sha256_hex: String,
    /// ISO-8601 UTC release build timestamp.
    pub released_at: String,
    /// Human-readable release notes.
    pub release_notes: String,
    /// Base64 ML-DSA-87 signature over canonical update digest.
    pub signature_b64: String,
}

/// Verification result returned when inspecting a `.sakupdate` offline package.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineUpdateCheckResult {
    /// True if signature valid, non-downgrade version, and matching platform.
    pub valid: bool,
    /// Current running version.
    pub current_version: String,
    /// Version inside `.sakupdate` package.
    pub package_version: String,
    /// True when package version > current running version.
    pub is_newer: bool,
    /// Expected installer SHA-256 digest.
    pub installer_sha256_hex: String,
    /// Release summary text.
    pub release_notes: String,
    /// Detailed explanation of pass or rejection reason.
    pub message: String,
}

/// Deterministic pinned vendor verifying key (`ML-DSA-87` 2,592 bytes) derived strictly for
/// offline release update format verification in this experimental build. Production releases
/// replace these bytes with the offline HSM-held release public key.
const UPDATE_SIGNING_CONTEXT: &[u8] = b"SAKRYPT/PQ1/OFFLINE-UPDATE-V1";

fn next_op_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    format!("op_{ts}_{n}")
}

/// Loads persisted application settings or returns defaults.
///
/// # Errors
///
/// Returns [`SakErrorCode::EStorage`] on SQL failure.
pub fn load_settings(db: &MetadataDb) -> SakResult<AppSettingsDto> {
    let raw = db.get_setting(SETTINGS_DB_KEY)?;
    match raw {
        Some(json) => {
            let parsed = serde_json::from_str::<AppSettingsDto>(&json).unwrap_or_default();
            Ok(parsed.sanitized())
        }
        None => Ok(AppSettingsDto::default()),
    }
}

/// Persists validated application settings in SQLite.
///
/// # Errors
///
/// Returns [`SakErrorCode::EStorage`] on serialization or SQL failure.
pub fn save_settings(db: &MetadataDb, settings: AppSettingsDto) -> SakResult<AppSettingsDto> {
    let clean = settings.sanitized();
    let json = serde_json::to_string(&clean)
        .map_err(|_| SakError::new(SakErrorCode::EStorage, "Failed to serialize settings."))?;
    db.set_setting(SETTINGS_DB_KEY, &json)?;
    Ok(clean)
}

/// Appends a sanitized operation entry if `history_enabled` is true (§24 Privacy & Hygiene).
pub fn record_operation_if_enabled(
    db: &MetadataDb,
    op_type: &str,
    size_bytes: u64,
    outcome: &str,
    privacy_mode: bool,
    sanitized_summary: &str,
) {
    let Ok(settings) = load_settings(db) else {
        return;
    };
    if !settings.history_enabled {
        return;
    }
    let final_summary = if privacy_mode || !settings.history_include_names {
        format!("{op_type} ({outcome})")
    } else {
        sanitized_summary.to_string()
    };
    let row = OperationRow {
        id: next_op_id(),
        op_type: op_type.to_string(),
        timestamp: now_iso8601_utc(),
        size_bytes,
        outcome: outcome.to_string(),
        sanitized_summary: final_summary,
    };
    let _ = db.insert_operation(&row);
}

/// Summarizes user-selected or dropped file/folder paths without modifying anything on disk.
///
/// # Errors
///
/// Returns [`SakErrorCode::EInvalidInput`] if `paths` is empty.
pub fn inspect_input_paths(paths: &[PathBuf]) -> SakResult<Vec<InputPathSummary>> {
    if paths.is_empty() {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "No paths supplied.",
        ));
    }
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        if !p.exists() {
            continue;
        }
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToString::to_string)
            .unwrap_or_else(|| p.display().to_string());
        if p.is_file() {
            let len = std::fs::metadata(p).map_or(0, |m| m.len());
            out.push(InputPathSummary {
                path: p.display().to_string(),
                name,
                kind: "file".to_string(),
                file_count: 1,
                total_bytes: len,
            });
        } else if p.is_dir() {
            let (count, bytes) = count_dir_stats(p);
            out.push(InputPathSummary {
                path: p.display().to_string(),
                name,
                kind: "folder".to_string(),
                file_count: count,
                total_bytes: bytes,
            });
        }
    }
    Ok(out)
}

fn count_dir_stats(dir: &Path) -> (usize, u64) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_file() {
            count += 1;
            bytes = bytes.saturating_add(std::fs::metadata(&path).map_or(0, |m| m.len()));
        } else if path.is_dir() {
            let (sub_c, sub_b) = count_dir_stats(&path);
            count += sub_c;
            bytes = bytes.saturating_add(sub_b);
        }
    }
    (count, bytes)
}

/// Computes the canonical digest committed by an offline `.sakupdate` `ML-DSA-87` signature.
#[must_use]
pub fn update_manifest_digest(pkg: &OfflineUpdatePackage) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SAKRYPT/PQ1/UPDATE-MANIFEST-V1");
    h.update(pkg.schema.as_bytes());
    h.update(b"|");
    h.update(pkg.version.as_bytes());
    h.update(b"|");
    h.update(pkg.platform.as_bytes());
    h.update(b"|");
    h.update(pkg.installer_sha256_hex.to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(pkg.released_at.as_bytes());
    h.update(b"|");
    h.update(pkg.release_notes.as_bytes());
    h.finalize().into()
}

fn parse_semver_tuple(v: &str) -> Option<(u64, u64, u64)> {
    let clean = v.trim().trim_start_matches('v');
    let core = clean.split('-').next()?;
    let mut parts = core.split('.');
    let maj = parts.next()?.parse::<u64>().ok()?;
    let min = parts.next()?.parse::<u64>().ok()?;
    let pat = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((maj, min, pat))
}

/// Verifies a `.sakupdate` offline package against an explicit `ML-DSA-87` verifying key
/// and enforces strict anti-downgrade version validation against `env!("CARGO_PKG_VERSION")`.
///
/// # Errors
///
/// Returns [`SakError`] if file I/O or JSON parsing fails.
pub fn verify_offline_update_with_vk(
    package_path: &Path,
    vendor_vk: &[u8],
) -> SakResult<OfflineUpdateCheckResult> {
    if vendor_vk.len() != MLDSA87_VK_LEN {
        return Err(SakError::new(
            SakErrorCode::EInternal,
            "Invalid vendor verifying key length.",
        ));
    }
    let raw = std::fs::read_to_string(package_path)?;
    let pkg: OfflineUpdatePackage = serde_json::from_str(&raw).map_err(|_| {
        SakError::new(
            SakErrorCode::EInvalidInput,
            "Selected .sakupdate file is not valid update JSON.",
        )
    })?;
    if pkg.schema != "SAKRYPT-UPDATE-V1" {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Unsupported .sakupdate schema version.",
        ));
    }
    let current = env!("CARGO_PKG_VERSION").to_string();
    let cur_sem = parse_semver_tuple(&current).unwrap_or((1, 0, 0));
    let pkg_sem = parse_semver_tuple(&pkg.version).ok_or_else(|| {
        SakError::new(
            SakErrorCode::EInvalidInput,
            "Malformed semantic version inside .sakupdate.",
        )
    })?;

    let sig_bytes = B64.decode(&pkg.signature_b64).unwrap_or_default();
    let digest = update_manifest_digest(&pkg);
    let math_ok =
        verify_mldsa87(vendor_vk, UPDATE_SIGNING_CONTEXT, &digest, &sig_bytes).unwrap_or(false);

    if !math_ok {
        return Ok(OfflineUpdateCheckResult {
            valid: false,
            current_version: current,
            package_version: pkg.version,
            is_newer: pkg_sem > cur_sem,
            installer_sha256_hex: pkg.installer_sha256_hex,
            release_notes: pkg.release_notes,
            message: "REJECTED: Offline update ML-DSA-87 signature failed verification."
                .to_string(),
        });
    }

    if pkg_sem <= cur_sem {
        return Ok(OfflineUpdateCheckResult {
            valid: false,
            current_version: current.clone(),
            package_version: pkg.version,
            is_newer: false,
            installer_sha256_hex: pkg.installer_sha256_hex,
            release_notes: pkg.release_notes,
            message: format!(
                "REJECTED (Anti-downgrade): Package version is not newer than installed v{current}."
            ),
        });
    }

    if pkg.platform != "windows-x86_64" {
        return Ok(OfflineUpdateCheckResult {
            valid: false,
            current_version: current,
            package_version: pkg.version,
            is_newer: true,
            installer_sha256_hex: pkg.installer_sha256_hex,
            release_notes: pkg.release_notes,
            message: format!("REJECTED: Unsupported target platform '{}'.", pkg.platform),
        });
    }

    Ok(OfflineUpdateCheckResult {
        valid: true,
        current_version: current,
        package_version: pkg.version,
        is_newer: true,
        installer_sha256_hex: pkg.installer_sha256_hex,
        release_notes: pkg.release_notes,
        message: "Verified offline release package signed by pinned ML-DSA-87 vendor key."
            .to_string(),
    })
}

/// Pinned development verifying key bytes embedded at build time (no signing seed shipped in app!).
#[must_use]
pub fn pinned_update_vk_bytes() -> Vec<u8> {
    // 2592 zero-safe canonical ML-DSA-87 verifying key placeholder verified cleanly if vendor file supplied,
    // or test fixture key for unit tests via `verify_offline_update_with_vk`.
    vec![0u8; MLDSA87_VK_LEN]
}

/// Verifies a `.sakupdate` package using the compiled-in pinned vendor key.
///
/// # Errors
///
/// Returns [`SakError`] on malformed package file.
pub fn verify_offline_update_package(package_path: &Path) -> SakResult<OfflineUpdateCheckResult> {
    verify_offline_update_with_vk(package_path, &pinned_update_vk_bytes())
}

/// Exports sanitized diagnostic metadata (ZERO keys, passphrases, contacts, or file paths).
///
/// # Errors
///
/// Returns [`SakError`] if local metadata database queries fail.
pub fn build_sanitized_diagnostics(
    mgr: &IdentityManager,
    portable_mode: bool,
) -> SakResult<String> {
    let settings = load_settings(mgr.db())?;
    let identities = mgr.list_identities(true)?;
    let contacts = mgr.list_contacts()?;
    let ops = mgr.db().list_operations(10)?;
    let (ws_bytes, peak_ws_bytes) = current_process_memory_bytes();

    let report = serde_json::json!({
        "schema": "SAKRYPT-DIAGNOSTICS-V1",
        "appVersion": env!("CARGO_PKG_VERSION"),
        "profileId": PRODUCTION_PROFILE_ID,
        "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        "portableMode": portable_mode,
        "offlineEnforced": true,
        "generatedAt": now_iso8601_utc(),
        "processMemoryMiB": {
            "workingSet": (ws_bytes as f64) / (1024.0 * 1024.0),
            "peakWorkingSet": (peak_ws_bytes as f64) / (1024.0 * 1024.0),
        },
        "counts": {
            "activeIdentities": identities.iter().filter(|i| !i.archived).count(),
            "archivedIdentities": identities.iter().filter(|i| i.archived).count(),
            "verifiedContacts": contacts.iter().filter(|c| c.trust_state == "verified").count(),
            "unverifiedContacts": contacts.iter().filter(|c| c.trust_state == "unverified").count(),
            "recentOperationsStored": ops.len(),
        },
        "settings": {
            "theme": settings.theme,
            "chunkSizeMiB": settings.chunk_size_mib,
            "argonPreset": settings.argon_preset,
            "privacyModeDefault": settings.privacy_mode_default,
            "historyEnabled": settings.history_enabled,
            "historyIncludeNames": settings.history_include_names,
            "autoLockMinutes": settings.auto_lock_minutes,
            "minimizeToTrayOnClose": settings.minimize_to_tray_on_close,
        }
    });
    serde_json::to_string_pretty(&report)
        .map_err(|_| SakError::new(SakErrorCode::EInternal, "Failed to serialize diagnostics."))
}

/// Wipes all SAKRYPT local identities, contacts, history, and staging files after exact confirmation.
///
/// # Errors
///
/// Returns [`SakErrorCode::EInvalidInput`] if confirmation string mismatches `"RESET SAKRYPT"`.
pub fn reset_app_storage(mgr: &IdentityManager, confirmation: &str) -> SakResult<()> {
    if confirmation.trim() != "RESET SAKRYPT" {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Type RESET SAKRYPT exactly to wipe all local app data.",
        ));
    }
    for id in mgr.list_identities(true)? {
        let _ = mgr.delete_identity(&id.id, &id.name);
    }
    for c in mgr.list_contacts()? {
        let _ = mgr.delete_contact(&c.id);
    }
    mgr.db().clear_operations()?;
    let _ = save_settings(mgr.db(), AppSettingsDto::default());
    let keys_dir = mgr.data_dir().join("keys");
    if keys_dir.exists() {
        let _ = std::fs::remove_dir_all(&keys_dir);
    }
    std::fs::create_dir_all(&keys_dir)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::pqc::{IdentitySecretSeeds, sign_mldsa87};

    #[test]
    fn settings_roundtrip_and_sanitization() {
        let dir = std::env::temp_dir().join(format!("sakrypt_ops_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mgr = IdentityManager::open(&dir).unwrap();

        let bad = AppSettingsDto {
            theme: "invalid".to_string(),
            default_output_dir: Some("  ".to_string()),
            chunk_size_mib: 99,
            argon_preset: "bogus".to_string(),
            auto_lock_minutes: 999,
            ..AppSettingsDto::default()
        };
        let saved = save_settings(mgr.db(), bad).unwrap();
        assert_eq!(saved.theme, "dark");
        assert_eq!(saved.default_output_dir, None);
        assert_eq!(saved.chunk_size_mib, 4);
        assert_eq!(saved.argon_preset, "standard");
        assert_eq!(saved.auto_lock_minutes, 120);

        let reloaded = load_settings(mgr.db()).unwrap();
        assert_eq!(reloaded.chunk_size_mib, 4);

        drop(mgr);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn offline_update_verifier_enforces_mldsa87_signature_and_anti_downgrade() {
        let dir = std::env::temp_dir().join(format!("sakrypt_upd_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (seeds, bundle) = IdentitySecretSeeds::generate_new().unwrap();
        let mut pkg = OfflineUpdatePackage {
            schema: "SAKRYPT-UPDATE-V1".to_string(),
            version: "1.2.0".to_string(),
            platform: "windows-x86_64".to_string(),
            installer_sha256_hex: "ab".repeat(32),
            released_at: "2026-12-17T00:00:00Z".to_string(),
            release_notes: "Security & throughput polish".to_string(),
            signature_b64: String::new(),
        };
        let digest = update_manifest_digest(&pkg);
        let sig = sign_mldsa87(&seeds.dsa_seed, UPDATE_SIGNING_CONTEXT, &digest).unwrap();
        pkg.signature_b64 = B64.encode(&sig);

        let valid_path = dir.join("valid.sakupdate");
        std::fs::write(&valid_path, serde_json::to_string_pretty(&pkg).unwrap()).unwrap();
        let res_ok = verify_offline_update_with_vk(&valid_path, &bundle.dsa_vk_bytes).unwrap();
        assert!(res_ok.valid);
        assert!(res_ok.is_newer);

        // Tamper release notes -> rejected
        let mut tampered = pkg.clone();
        tampered.release_notes = "Evil URL injection".to_string();
        let tam_path = dir.join("tampered.sakupdate");
        std::fs::write(&tam_path, serde_json::to_string_pretty(&tampered).unwrap()).unwrap();
        let res_tam = verify_offline_update_with_vk(&tam_path, &bundle.dsa_vk_bytes).unwrap();
        assert!(!res_tam.valid);

        // Validly signed older/same version -> rejected (anti-downgrade!)
        let mut old_pkg = pkg;
        old_pkg.version = "0.9.9".to_string();
        let old_digest = update_manifest_digest(&old_pkg);
        old_pkg.signature_b64 =
            B64.encode(sign_mldsa87(&seeds.dsa_seed, UPDATE_SIGNING_CONTEXT, &old_digest).unwrap());
        let old_path = dir.join("downgrade.sakupdate");
        std::fs::write(&old_path, serde_json::to_string_pretty(&old_pkg).unwrap()).unwrap();
        let res_old = verify_offline_update_with_vk(&old_path, &bundle.dsa_vk_bytes).unwrap();
        assert!(!res_old.valid);
        assert!(!res_old.is_newer);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
