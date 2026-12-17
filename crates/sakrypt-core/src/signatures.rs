//! Detached `.saksig` v1 and embedded `.sak` ML-DSA-87 digital signature signing & verification (§8.7, M07).

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::container::{SignatureOutcome, hash_file_sha256, parse_container_file};
use crate::identity::{IdentityManager, now_iso8601_utc};
use crate::pqc::{IdentitySecretSeeds, PQ1_SIG_CONTEXT, sign_mldsa87, verify_mldsa87};
use crate::{SakError, SakErrorCode, SakResult};

/// Detached `.saksig` JSON envelope (`SAKRYPT-SAKSIG-V1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SakSigFile {
    /// Schema marker (`SAKRYPT-SAKSIG-V1`).
    pub schema: String,
    /// Algorithm (`ML-DSA-87`).
    pub algorithm: String,
    /// Original signed file name.
    pub target_file_name: String,
    /// Signed file byte size.
    pub target_size_bytes: u64,
    /// SHA-256 hex digest of the signed file.
    pub target_sha256_hex: String,
    /// ISO-8601 UTC signature timestamp.
    pub signed_at: String,
    /// 64-char uppercase hex fingerprint of the signing SAK ID.
    pub signer_fingerprint: String,
    /// Base64-encoded 2,592-byte ML-DSA-87 verifying key.
    pub signer_vk_b64: String,
    /// Base64-encoded 4,627-byte ML-DSA-87 signature.
    pub signature_b64: String,
}

/// Result returned to the Signatures screen (`M07`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureVerificationResult {
    /// One of `valid_verified`, `valid_unverified`, `invalid`, `unsigned`.
    pub outcome: SignatureOutcome,
    /// Display name of signer if known locally (or `None`).
    pub signer_name: Option<String>,
    /// 64-char uppercase hex fingerprint.
    pub signer_fingerprint: Option<String>,
    /// Timestamp when signed.
    pub signed_at: Option<String>,
    /// Target file SHA-256 digest hex.
    pub target_digest_hex: String,
    /// Algorithm (`ML-DSA-87`).
    pub algorithm: String,
    /// Clear human-readable explanation of outcome.
    pub details: String,
}

fn detached_canonical_digest(
    size_bytes: u64,
    file_sha256_bytes: &[u8; 32],
    signed_at: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SAKRYPT/PQ1/DETACHED-SIG-V1");
    h.update(size_bytes.to_be_bytes());
    h.update(file_sha256_bytes);
    h.update(signed_at.as_bytes());
    h.finalize().into()
}

/// Signs any file on disk producing a detached `.saksig` file.
///
/// # Errors
///
/// Returns [`SakError`] if input cannot be read or signing fails.
pub fn sign_file_detached(
    target_path: &Path,
    output_sig_path: &Path,
    signer_seeds: &IdentitySecretSeeds,
    signer_fingerprint: &str,
) -> SakResult<SakSigFile> {
    if !target_path.is_file() {
        return Err(SakError::new(
            SakErrorCode::ENotFound,
            "Target file to sign was not found.",
        ));
    }
    let meta = std::fs::metadata(target_path)?;
    let size_bytes = meta.len();
    let digest_hex = hash_file_sha256(target_path)?;
    let digest_vec = hex::decode(&digest_hex)
        .map_err(|_| SakError::new(SakErrorCode::EInternal, "Digest hex encode failed."))?;
    let digest_arr: [u8; 32] = digest_vec
        .try_into()
        .map_err(|_| SakError::new(SakErrorCode::EInternal, "Digest length mismatch."))?;

    let signed_at = now_iso8601_utc();
    let canonical = detached_canonical_digest(size_bytes, &digest_arr, &signed_at);
    let sig_bytes = sign_mldsa87(&signer_seeds.dsa_seed, PQ1_SIG_CONTEXT, &canonical)?;
    let pub_bundle = signer_seeds.public_bundle()?;

    let saksig = SakSigFile {
        schema: "SAKRYPT-SAKSIG-V1".to_string(),
        algorithm: "ML-DSA-87".to_string(),
        target_file_name: target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string(),
        target_size_bytes: size_bytes,
        target_sha256_hex: digest_hex,
        signed_at,
        signer_fingerprint: signer_fingerprint.to_string(),
        signer_vk_b64: B64.encode(&pub_bundle.dsa_vk_bytes),
        signature_b64: B64.encode(&sig_bytes),
    };

    let json = serde_json::to_string_pretty(&saksig)
        .map_err(|_| SakError::new(SakErrorCode::EInternal, "Failed to encode .saksig JSON."))?;
    std::fs::write(output_sig_path, json)?;
    Ok(saksig)
}

fn resolve_signer_trust(
    fp: &str,
    mgr: Option<&IdentityManager>,
) -> SakResult<(bool, Option<String>)> {
    let Some(m) = mgr else {
        return Ok((false, None));
    };
    for id in m.list_identities(true)? {
        if id.fingerprint.eq_ignore_ascii_case(fp) {
            return Ok((true, Some(format!("{} (Your SAK ID)", id.name))));
        }
    }
    for cnt in m.list_contacts()? {
        if cnt.fingerprint.eq_ignore_ascii_case(fp) {
            return Ok((cnt.trust_state == "verified", Some(cnt.name)));
        }
    }
    Ok((false, None))
}

/// Verifies a detached `.saksig` file against `target_path`, optionally requiring an expected signer fingerprint.
///
/// # Errors
///
/// Returns [`SakError`] if files cannot be read or `.saksig` is unreadable JSON.
pub fn verify_file_detached(
    target_path: &Path,
    sig_path: &Path,
    expected_signer_fp: Option<&str>,
    mgr: Option<&IdentityManager>,
) -> SakResult<SignatureVerificationResult> {
    if !target_path.is_file() {
        return Err(SakError::new(
            SakErrorCode::ENotFound,
            "Target file to verify was not found.",
        ));
    }
    let raw_sig = std::fs::read_to_string(sig_path)?;
    let parsed: SakSigFile = serde_json::from_str(&raw_sig).map_err(|_| {
        SakError::new(
            SakErrorCode::EInvalidInput,
            "Signature file is not valid .saksig JSON.",
        )
    })?;
    if parsed.schema != "SAKRYPT-SAKSIG-V1" || parsed.algorithm != "ML-DSA-87" {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Unsupported .saksig schema or algorithm.",
        ));
    }

    let actual_size = std::fs::metadata(target_path)?.len();
    let actual_digest_hex = hash_file_sha256(target_path)?;
    let actual_digest_vec = hex::decode(&actual_digest_hex)
        .map_err(|_| SakError::new(SakErrorCode::EInternal, "Digest hex error."))?;
    let actual_digest_arr: [u8; 32] = actual_digest_vec
        .try_into()
        .map_err(|_| SakError::new(SakErrorCode::EInternal, "Digest len error."))?;

    let (trusted, resolved_name) = resolve_signer_trust(&parsed.signer_fingerprint, mgr)?;

    if actual_size != parsed.target_size_bytes
        || !actual_digest_hex.eq_ignore_ascii_case(&parsed.target_sha256_hex)
    {
        return Ok(SignatureVerificationResult {
            outcome: SignatureOutcome::Invalid,
            signer_name: resolved_name,
            signer_fingerprint: Some(parsed.signer_fingerprint),
            signed_at: Some(parsed.signed_at),
            target_digest_hex: actual_digest_hex,
            algorithm: "ML-DSA-87".to_string(),
            details: "INVALID: The target file has been modified since this signature was created."
                .to_string(),
        });
    }

    if let Some(exp_fp) = expected_signer_fp.filter(|s| !s.trim().is_empty())
        && !exp_fp
            .trim()
            .eq_ignore_ascii_case(&parsed.signer_fingerprint)
    {
        return Ok(SignatureVerificationResult {
            outcome: SignatureOutcome::Invalid,
            signer_name: resolved_name,
            signer_fingerprint: Some(parsed.signer_fingerprint),
            signed_at: Some(parsed.signed_at),
            target_digest_hex: actual_digest_hex,
            algorithm: "ML-DSA-87".to_string(),
            details: "INVALID: Signature belongs to a different signer fingerprint than expected."
                .to_string(),
        });
    }

    let vk = match B64.decode(&parsed.signer_vk_b64) {
        Ok(b) => b,
        Err(_) => {
            return Ok(SignatureVerificationResult {
                outcome: SignatureOutcome::Invalid,
                signer_name: resolved_name,
                signer_fingerprint: Some(parsed.signer_fingerprint),
                signed_at: Some(parsed.signed_at),
                target_digest_hex: actual_digest_hex,
                algorithm: "ML-DSA-87".to_string(),
                details: "INVALID: Corrupted signer verifying key inside .saksig.".to_string(),
            });
        }
    };
    let sig_bytes = match B64.decode(&parsed.signature_b64) {
        Ok(b) => b,
        Err(_) => {
            return Ok(SignatureVerificationResult {
                outcome: SignatureOutcome::Invalid,
                signer_name: resolved_name,
                signer_fingerprint: Some(parsed.signer_fingerprint),
                signed_at: Some(parsed.signed_at),
                target_digest_hex: actual_digest_hex,
                algorithm: "ML-DSA-87".to_string(),
                details: "INVALID: Corrupted signature bytes inside .saksig.".to_string(),
            });
        }
    };

    let canonical = detached_canonical_digest(actual_size, &actual_digest_arr, &parsed.signed_at);
    let math_valid = verify_mldsa87(&vk, PQ1_SIG_CONTEXT, &canonical, &sig_bytes).unwrap_or(false);

    if !math_valid {
        return Ok(SignatureVerificationResult {
            outcome: SignatureOutcome::Invalid,
            signer_name: resolved_name,
            signer_fingerprint: Some(parsed.signer_fingerprint),
            signed_at: Some(parsed.signed_at),
            target_digest_hex: actual_digest_hex,
            algorithm: "ML-DSA-87".to_string(),
            details: "INVALID: ML-DSA-87 cryptographic signature verification failed.".to_string(),
        });
    }

    if trusted {
        Ok(SignatureVerificationResult {
            outcome: SignatureOutcome::ValidVerified,
            signer_name: resolved_name,
            signer_fingerprint: Some(parsed.signer_fingerprint),
            signed_at: Some(parsed.signed_at),
            target_digest_hex: actual_digest_hex,
            algorithm: "ML-DSA-87".to_string(),
            details: "Valid — signer identity is locally verified.".to_string(),
        })
    } else {
        Ok(SignatureVerificationResult {
            outcome: SignatureOutcome::ValidUnverified,
            signer_name: resolved_name,
            signer_fingerprint: Some(parsed.signer_fingerprint),
            signed_at: Some(parsed.signed_at),
            target_digest_hex: actual_digest_hex,
            algorithm: "ML-DSA-87".to_string(),
            details: "Valid math — identity unverified. Compare signer fingerprint out-of-band before trusting authorship.".to_string(),
        })
    }
}

/// Verifies an embedded signature inside a `.sak` container without needing decryption keys.
///
/// # Errors
///
/// Returns [`SakError`] if container header parsing fails.
pub fn verify_embedded_sak_signature(
    sak_path: &Path,
    expected_signer_fp: Option<&str>,
    mgr: Option<&IdentityManager>,
) -> SakResult<SignatureVerificationResult> {
    let parsed = parse_container_file(sak_path)?;
    let pay_digest_hex = hex::encode(parsed.payload_sha256);

    let Some((fp, vk, sig)) = &parsed.signature else {
        return Ok(SignatureVerificationResult {
            outcome: SignatureOutcome::Unsigned,
            signer_name: None,
            signer_fingerprint: None,
            signed_at: None,
            target_digest_hex: pay_digest_hex,
            algorithm: "ML-DSA-87".to_string(),
            details: "This .sak container does not contain an embedded sender signature."
                .to_string(),
        });
    };

    let (trusted, resolved_name) = resolve_signer_trust(fp, mgr)?;
    if let Some(exp_fp) = expected_signer_fp.filter(|s| !s.trim().is_empty())
        && !exp_fp.trim().eq_ignore_ascii_case(fp)
    {
        return Ok(SignatureVerificationResult {
            outcome: SignatureOutcome::Invalid,
            signer_name: resolved_name,
            signer_fingerprint: Some(fp.clone()),
            signed_at: None,
            target_digest_hex: pay_digest_hex,
            algorithm: "ML-DSA-87".to_string(),
            details: "INVALID: Package was signed by a different fingerprint than expected."
                .to_string(),
        });
    }

    // Stream payload digest verification so tampered payload is also caught
    let mut f = std::fs::File::open(sak_path)?;
    std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(parsed.payload_range.0))?;
    let mut rem = parsed.payload_range.1;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    while rem > 0 {
        let want = usize::try_from(rem.min(buf.len() as u64)).unwrap_or(1024 * 1024);
        std::io::Read::read_exact(&mut f, &mut buf[..want])?;
        hasher.update(&buf[..want]);
        rem -= want as u64;
    }
    let actual_pay_sha: [u8; 32] = hasher.finalize().into();
    if !crate::kdf::constant_time_eq(&actual_pay_sha, &parsed.payload_sha256) {
        return Ok(SignatureVerificationResult {
            outcome: SignatureOutcome::Invalid,
            signer_name: resolved_name,
            signer_fingerprint: Some(fp.clone()),
            signed_at: None,
            target_digest_hex: hex::encode(actual_pay_sha),
            algorithm: "ML-DSA-87".to_string(),
            details: "INVALID: Container payload digest mismatches signed integrity block."
                .to_string(),
        });
    }

    let mut canonical_h = Sha256::new();
    canonical_h.update(b"SAKRYPT/PQ1/CONTAINER-SIG-V1");
    canonical_h.update(parsed.outer_header_bytes);
    canonical_h.update(&parsed.recipients_raw);
    canonical_h.update(&parsed.manifest_raw);
    canonical_h.update(parsed.integrity_raw);
    canonical_h.update(parsed.padding_len.to_be_bytes());
    let canonical: [u8; 32] = canonical_h.finalize().into();

    let math_ok = verify_mldsa87(vk, PQ1_SIG_CONTEXT, &canonical, sig).unwrap_or(false);
    if !math_ok {
        return Ok(SignatureVerificationResult {
            outcome: SignatureOutcome::Invalid,
            signer_name: resolved_name,
            signer_fingerprint: Some(fp.clone()),
            signed_at: None,
            target_digest_hex: pay_digest_hex,
            algorithm: "ML-DSA-87".to_string(),
            details: "INVALID: Embedded ML-DSA-87 container signature failed verification."
                .to_string(),
        });
    }

    if trusted {
        Ok(SignatureVerificationResult {
            outcome: SignatureOutcome::ValidVerified,
            signer_name: resolved_name,
            signer_fingerprint: Some(fp.clone()),
            signed_at: None,
            target_digest_hex: pay_digest_hex,
            algorithm: "ML-DSA-87".to_string(),
            details: "Valid — signer identity is locally verified.".to_string(),
        })
    } else {
        Ok(SignatureVerificationResult {
            outcome: SignatureOutcome::ValidUnverified,
            signer_name: resolved_name,
            signer_fingerprint: Some(fp.clone()),
            signed_at: None,
            target_digest_hex: pay_digest_hex,
            algorithm: "ML-DSA-87".to_string(),
            details: "Valid math — identity unverified. Confirm signer fingerprint out-of-band."
                .to_string(),
        })
    }
}

/// Formats a plain-text `.saksig.report` verification report (§8.7).
#[must_use]
pub fn format_verification_report(
    target_label: &str,
    result: &SignatureVerificationResult,
) -> String {
    let outcome_label = match result.outcome {
        SignatureOutcome::ValidVerified => "VALID — SIGNER VERIFIED",
        SignatureOutcome::ValidUnverified => "VALID MATH — IDENTITY UNVERIFIED",
        SignatureOutcome::Invalid => "INVALID — TAMPERED OR WRONG SIGNER",
        SignatureOutcome::Unsigned => "UNSIGNED",
    };
    format!(
        "SAKRYPT Signature Verification Report\n\
         ======================================\n\
         Outcome:            {outcome_label}\n\
         Algorithm:          {}\n\
         Target:             {target_label}\n\
         Target SHA-256:     {}\n\
         Signer Name:        {}\n\
         Signer Fingerprint: {}\n\
         Signed At (UTC):    {}\n\
         Verified At (UTC):  {}\n\
         Details:            {}\n",
        result.algorithm,
        result.target_digest_hex,
        result
            .signer_name
            .as_deref()
            .unwrap_or("(Unknown / Not in Contacts)"),
        result.signer_fingerprint.as_deref().unwrap_or("(None)"),
        result
            .signed_at
            .as_deref()
            .unwrap_or("(Embedded container — no plaintext timestamp)"),
        now_iso8601_utc(),
        result.details,
    )
}
