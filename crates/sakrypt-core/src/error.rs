//! Typed error definitions shared across `sakrypt-core` and the Tauri IPC boundary.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Machine-readable error codes matching `@sakrypt/shared` `SakErrorCodeSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SakErrorCode {
    /// Unsupported or unrecognized `.sak` container format version.
    EFormatVersion,
    /// Unsupported cryptographic profile identifier.
    EProfileUnsupported,
    /// Authentication tag, signature, or passphrase verification failed.
    EAuthFailed,
    /// No local identity is eligible to unwrap the container CEK.
    EKeyIneligible,
    /// Insufficient destination disk space detected prior to processing.
    EDiskSpace,
    /// Operation was cancelled cleanly by the user.
    ECancelled,
    /// Vault is locked and cannot serve plaintext operations.
    EVaultLocked,
    /// Vault container failed integrity or journal verification.
    EVaultCorrupt,
    /// Caller supplied invalid or malformed input parameters.
    EInvalidInput,
    /// Requested identity, contact, vault, or file was not found.
    ENotFound,
    /// Resource or identifier already exists.
    EDuplicate,
    /// Internal cryptographic primitive failure.
    ECrypto,
    /// Local storage or SQLite metadata failure.
    EStorage,
    /// Filesystem I/O failure.
    EIo,
    /// Offline update signature verification failed.
    EUpdateSignature,
    /// Offline update package attempted a version downgrade.
    EUpdateDowngrade,
    /// Unexpected internal error (never contains secret material).
    EInternal,
}

/// User-safe error payload crossing the IPC boundary.
///
/// Security invariant (§7): `message` and `detail` must NEVER include key
/// material, passphrases, plaintext paths inside encrypted manifests, or
/// secret-derived bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("{code:?}: {message}")]
pub struct SakError {
    /// Stable error code for programmatic handling in TypeScript.
    pub code: SakErrorCode,
    /// Plain-language explanation safe for UI display.
    pub message: String,
    /// Optional non-sensitive diagnostic detail.
    pub detail: Option<String>,
}

impl SakError {
    /// Constructs a new [`SakError`] without optional detail.
    #[must_use]
    pub fn new(code: SakErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
        }
    }

    /// Attaches safe diagnostic context to an existing error.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

impl From<std::io::Error> for SakError {
    fn from(err: std::io::Error) -> Self {
        Self::new(SakErrorCode::EIo, "A filesystem operation failed.")
            .with_detail(format!("os_error_kind={:?}", err.kind()))
    }
}

/// Convenience result alias for `sakrypt-core`.
pub type SakResult<T> = Result<T, SakError>;
