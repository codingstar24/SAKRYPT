//! Public identity `.sakpub` canonical serialization and compressed QR transport (§8.2).

use std::io::{Read as _, Write as _};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use serde::{Deserialize, Serialize};

use crate::pqc::PublicBundle;
use crate::{SakError, SakErrorCode, SakResult};

const MAX_QR_DECOMPRESSED_BYTES: usize = 32 * 1024;

/// Portable `.sakpub` JSON envelope (§8.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SakPubEnvelope {
    /// Envelope schema tag (`SAKRYPT-SAKPUB-V1`).
    pub schema: String,
    /// User-chosen display name.
    pub name: String,
    /// ISO-8601 UTC creation timestamp string.
    pub created_at: String,
    /// Optional contact note.
    pub note: Option<String>,
    /// Canonical SHA-256 fingerprint (64 uppercase hex chars).
    pub fingerprint: String,
    /// Underlying PQ1 public keys.
    pub bundle: PublicBundle,
}

impl SakPubEnvelope {
    /// Validates structural correctness AND recomputes the fingerprint to ensure integrity.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EFormatVersion`] or [`SakErrorCode::EInvalidInput`] on mismatch.
    pub fn validate(&self) -> SakResult<()> {
        if self.schema != "SAKRYPT-SAKPUB-V1" {
            return Err(SakError::new(
                SakErrorCode::EFormatVersion,
                "Unrecognized .sakpub public identity schema.",
            ));
        }
        if self.name.trim().is_empty() {
            return Err(SakError::new(
                SakErrorCode::EInvalidInput,
                "Public identity display name cannot be empty.",
            ));
        }
        let expected_fp = self.bundle.fingerprint_hex()?;
        if !expected_fp.eq_ignore_ascii_case(self.fingerprint.trim()) {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Public identity fingerprint does not match the embedded public keys.",
            ));
        }
        Ok(())
    }

    /// Serializes as pretty JSON suitable for `.sakpub` files and clipboard sharing.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EInternal`] if JSON serialization fails.
    pub fn to_sakpub_json(&self) -> SakResult<String> {
        serde_json::to_string_pretty(self)
            .map_err(|_| SakError::new(SakErrorCode::EInternal, "Failed to encode .sakpub JSON."))
    }

    /// Parses and validates a `.sakpub` JSON string.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EInvalidInput`] if JSON is malformed or validation fails.
    pub fn from_sakpub_json(raw: &str) -> SakResult<Self> {
        let parsed: Self = serde_json::from_str(raw.trim()).map_err(|_| {
            SakError::new(
                SakErrorCode::EInvalidInput,
                "Corrupt or malformed .sakpub identity text.",
            )
        })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Compresses the envelope into a compact Base64 string (`SAKPUBZ1:...`) for QR transport.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EInternal`] on compression failure.
    pub fn to_compact_qr_payload(&self) -> SakResult<String> {
        self.validate()?;
        let compact_json = serde_json::to_vec(self).map_err(|_| {
            SakError::new(SakErrorCode::EInternal, "Failed to serialize QR bundle.")
        })?;
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&compact_json)?;
        let compressed = encoder.finish()?;
        Ok(format!("SAKPUBZ1:{}", B64.encode(compressed)))
    }

    /// Decompresses and validates a `SAKPUBZ1:...` compact QR payload (or plain `.sakpub` JSON).
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EInvalidInput`] on corrupt payload or decompression bomb exceeding 32 KiB.
    pub fn from_import_text(raw: &str) -> SakResult<Self> {
        let trimmed = raw.trim();
        if let Some(b64_part) = trimmed.strip_prefix("SAKPUBZ1:") {
            let compressed = B64.decode(b64_part.trim()).map_err(|_| {
                SakError::new(
                    SakErrorCode::EInvalidInput,
                    "Corrupt base64 encoding inside QR identity bundle.",
                )
            })?;
            let decoder = DeflateDecoder::new(compressed.as_slice());
            let mut bounded = decoder.take((MAX_QR_DECOMPRESSED_BYTES + 1) as u64);
            let mut decompressed = Vec::new();
            bounded.read_to_end(&mut decompressed).map_err(|_| {
                SakError::new(
                    SakErrorCode::EInvalidInput,
                    "Corrupt compressed data inside QR identity bundle.",
                )
            })?;
            if decompressed.len() > MAX_QR_DECOMPRESSED_BYTES {
                return Err(SakError::new(
                    SakErrorCode::EInvalidInput,
                    "QR identity bundle exceeded maximum safe size.",
                ));
            }
            let json_str = String::from_utf8(decompressed).map_err(|_| {
                SakError::new(
                    SakErrorCode::EInvalidInput,
                    "QR identity bundle contains invalid UTF-8.",
                )
            })?;
            Self::from_sakpub_json(&json_str)
        } else {
            Self::from_sakpub_json(trimmed)
        }
    }
}
