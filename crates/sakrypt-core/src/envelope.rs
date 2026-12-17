//! High-level cryptographic envelope operations for profile `PQ1` (§8.3–§8.5).

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::kdf::{
    ARGON2_SALT_LEN, ArgonParamsSpec, ArgonPreset, INFO_PW_KEK, derive_argon2id_key,
    fill_os_random, hkdf_sha256_32, random_256, unwrap_cek, wrap_cek,
};
use crate::pqc::{
    IdentitySecretSeeds, PQ1_SIG_CONTEXT, PublicBundle, RecipientKemEnvelope,
    kem_decapsulate_and_unwrap, kem_encapsulate_and_wrap, sign_mldsa87, verify_mldsa87,
};
use crate::stream::{decrypt_framed_stream, encrypt_framed_stream, validate_chunk_size_mib};
use crate::{PRODUCTION_PROFILE_ID, SakError, SakErrorCode, SakResult};

/// Recipient key-protection slot inside a `PQ1` envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum EnvelopeSlot {
    /// Post-quantum ML-KEM-1024 + HKDF + AES-256-KW recipient slot.
    Kem {
        /// Display or opaque HKDF recipient hint.
        label: String,
        /// Whether `label` is an opaque privacy-mode identifier.
        opaque: bool,
        /// Recipient public key fingerprint hex (empty in privacy mode).
        recipient_fingerprint: Option<String>,
        /// Encapsulated secret + wrapped CEK.
        envelope: RecipientKemEnvelope,
    },
    /// Argon2id + HKDF + AES-256-KW password slot.
    Password {
        /// 16-byte random Argon2id salt.
        salt: Vec<u8>,
        /// Explicit Argon2id parameters used to derive KEK.
        argon_params: ArgonParamsSpec,
        /// AES-256-KW wrapped CEK.
        wrapped_cek: Vec<u8>,
    },
}

/// Optional sender signature binding header metadata and ciphertext digest.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeSignature {
    /// Signer public identity fingerprint.
    pub signer_fingerprint: String,
    /// Embedded ML-DSA-87 verifying key bytes.
    pub signer_vk_bytes: Vec<u8>,
    /// ML-DSA-87 signature over canonical digest.
    pub signature_bytes: Vec<u8>,
}

/// Complete Phase 1 envelope metadata header.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeHeader {
    /// Version (`1`).
    pub version: u8,
    /// Cryptographic profile (`PQ1`).
    pub profile: String,
    /// Package nonce binding recipient slots and AAD.
    pub package_nonce: [u8; 16],
    /// Chunk size in MiB used during streaming encryption.
    pub chunk_size_mib: u32,
    /// SHA-256 digest of the framed ciphertext payload.
    pub ciphertext_sha256_hex: String,
    /// Recipient or password slots.
    pub slots: Vec<EnvelopeSlot>,
    /// Optional sender signature.
    pub signature: Option<EnvelopeSignature>,
}

impl EnvelopeHeader {
    /// Canonical byte serialization of header fields covered by `PQ1` signatures (excluding `signature` itself).
    #[must_use]
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(b"SAKRYPT/PQ1/CANONICAL-HDR-V1");
        h.update([self.version]);
        h.update(self.profile.as_bytes());
        h.update(self.package_nonce);
        h.update(self.chunk_size_mib.to_be_bytes());
        h.update(self.ciphertext_sha256_hex.as_bytes());
        h.update((self.slots.len() as u32).to_be_bytes());
        for slot in &self.slots {
            match slot {
                EnvelopeSlot::Kem {
                    label,
                    opaque,
                    recipient_fingerprint,
                    envelope,
                } => {
                    h.update([0x01]);
                    h.update([u8::from(*opaque)]);
                    h.update((label.len() as u32).to_be_bytes());
                    h.update(label.as_bytes());
                    if let Some(fp) = recipient_fingerprint {
                        h.update((fp.len() as u32).to_be_bytes());
                        h.update(fp.as_bytes());
                    } else {
                        h.update(0u32.to_be_bytes());
                    }
                    h.update(&envelope.kem_ciphertext);
                    h.update(&envelope.wrapped_cek);
                }
                EnvelopeSlot::Password {
                    salt,
                    argon_params,
                    wrapped_cek,
                } => {
                    h.update([0x02]);
                    h.update(salt);
                    h.update(argon_params.m_cost_kib.to_be_bytes());
                    h.update(argon_params.t_cost.to_be_bytes());
                    h.update(argon_params.p_cost.to_be_bytes());
                    h.update(wrapped_cek);
                }
            }
        }
        h.finalize().to_vec()
    }
}

/// Phase 1 in-memory/streamed package produced by `seal_bytes`.
#[derive(Debug, Clone)]
pub struct SealedEnvelope {
    /// Envelope header.
    pub header: EnvelopeHeader,
    /// Framed secretstream ciphertext bytes.
    pub ciphertext: Vec<u8>,
}

/// Encrypts `plaintext` once under a fresh CEK for one or more `recipients` (ML-KEM-1024)
/// and optional `signer` (ML-DSA-87).
///
/// # Errors
///
/// Returns [`SakError`] if recipients is empty, chunk size is invalid, or crypto fails.
pub fn seal_for_recipients(
    plaintext: &[u8],
    recipients: &[(&str, &PublicBundle)],
    signer: Option<&IdentitySecretSeeds>,
    chunk_size_mib: u32,
    privacy_mode: bool,
) -> SakResult<SealedEnvelope> {
    if recipients.is_empty() {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "At least one recipient identity is required.",
        ));
    }
    let chunk_size = validate_chunk_size_mib(chunk_size_mib)?;
    let cek = random_256()?;
    let mut package_nonce = [0u8; 16];
    fill_os_random(&mut package_nonce)?;

    let mut ciphertext = Vec::with_capacity(plaintext.len() + 256);
    let mut cursor = std::io::Cursor::new(plaintext);
    encrypt_framed_stream(
        &mut cursor,
        &mut ciphertext,
        &cek,
        chunk_size,
        &package_nonce,
    )?;

    let ct_digest = hex::encode(crate::kdf::sha256(&ciphertext));

    let mut slots = Vec::with_capacity(recipients.len());
    for (name, bundle) in recipients {
        bundle.validate()?;
        let fp = bundle.fingerprint_hex()?;
        let envelope = kem_encapsulate_and_wrap(&bundle.kem_ek_bytes, &cek, &package_nonce)?;
        let (label, recipient_fingerprint) = if privacy_mode {
            let opaque_id = bundle.opaque_recipient_token(&package_nonce)?;
            (hex::encode(opaque_id), None)
        } else {
            ((*name).to_string(), Some(fp))
        };
        slots.push(EnvelopeSlot::Kem {
            label,
            opaque: privacy_mode,
            recipient_fingerprint,
            envelope,
        });
    }

    let mut header = EnvelopeHeader {
        version: 1,
        profile: PRODUCTION_PROFILE_ID.to_string(),
        package_nonce,
        chunk_size_mib,
        ciphertext_sha256_hex: ct_digest,
        slots,
        signature: None,
    };

    if let Some(signer_seeds) = signer {
        let pub_bundle = signer_seeds.public_bundle()?;
        let canonical = header.canonical_signing_bytes();
        let sig_bytes = sign_mldsa87(&signer_seeds.dsa_seed, PQ1_SIG_CONTEXT, &canonical)?;
        header.signature = Some(EnvelopeSignature {
            signer_fingerprint: pub_bundle.fingerprint_hex()?,
            signer_vk_bytes: pub_bundle.dsa_vk_bytes,
            signature_bytes: sig_bytes,
        });
    }

    Ok(SealedEnvelope { header, ciphertext })
}

/// Encrypts `plaintext` using Argon2id password protection (§8.4).
///
/// # Errors
///
/// Returns [`SakError`] if password is empty or crypto fails.
pub fn seal_with_password(
    plaintext: &[u8],
    passphrase: &[u8],
    preset: ArgonPreset,
    chunk_size_mib: u32,
) -> SakResult<SealedEnvelope> {
    if passphrase.is_empty() {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Passphrase cannot be empty.",
        ));
    }
    let chunk_size = validate_chunk_size_mib(chunk_size_mib)?;
    let cek = random_256()?;
    let mut package_nonce = [0u8; 16];
    fill_os_random(&mut package_nonce)?;
    let mut salt = [0u8; ARGON2_SALT_LEN];
    fill_os_random(&mut salt)?;

    let argon_params = preset.params();
    let base_key = derive_argon2id_key(passphrase, &salt, argon_params)?;
    let kek = hkdf_sha256_32(Some(&package_nonce), &base_key[..], INFO_PW_KEK)?;
    let wrapped_cek = wrap_cek(&kek, &cek)?;

    let mut ciphertext = Vec::with_capacity(plaintext.len() + 256);
    let mut cursor = std::io::Cursor::new(plaintext);
    encrypt_framed_stream(
        &mut cursor,
        &mut ciphertext,
        &cek,
        chunk_size,
        &package_nonce,
    )?;

    let ct_digest = hex::encode(crate::kdf::sha256(&ciphertext));

    let header = EnvelopeHeader {
        version: 1,
        profile: PRODUCTION_PROFILE_ID.to_string(),
        package_nonce,
        chunk_size_mib,
        ciphertext_sha256_hex: ct_digest,
        slots: vec![EnvelopeSlot::Password {
            salt: salt.to_vec(),
            argon_params,
            wrapped_cek: wrapped_cek.to_vec(),
        }],
        signature: None,
    };

    Ok(SealedEnvelope { header, ciphertext })
}

/// Decrypts a `SealedEnvelope` using a recipient's secret seeds, verifying profile, integrity, and optional signature.
///
/// Returns `(plaintext, signature_valid: Option<bool>)`.
///
/// # Errors
///
/// Returns [`SakErrorCode::EFormatVersion`], [`SakErrorCode::EProfileUnsupported`],
/// [`SakErrorCode::EKeyIneligible`], or [`SakErrorCode::EAuthFailed`].
pub fn open_with_identity(
    sealed: &SealedEnvelope,
    identity: &IdentitySecretSeeds,
) -> SakResult<(Vec<u8>, Option<bool>)> {
    validate_header_profile(&sealed.header)?;
    let sig_valid = verify_envelope_signature(sealed)?;

    let actual_digest = hex::encode(crate::kdf::sha256(&sealed.ciphertext));
    if !crate::kdf::constant_time_eq(
        actual_digest.as_bytes(),
        sealed.header.ciphertext_sha256_hex.as_bytes(),
    ) {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Ciphertext digest check failed (package may be tampered or corrupted).",
        ));
    }

    let mut recovered_cek: Option<Zeroizing<[u8; 32]>> = None;
    for slot in &sealed.header.slots {
        if let EnvelopeSlot::Kem { envelope, .. } = slot
            && let Ok(cek) = kem_decapsulate_and_unwrap(
                &identity.kem_seed,
                envelope,
                &sealed.header.package_nonce,
            )
        {
            recovered_cek = Some(cek);
            break;
        }
    }

    let cek = recovered_cek.ok_or_else(|| {
        SakError::new(
            SakErrorCode::EKeyIneligible,
            "Your selected SAK ID is not an authorized recipient of this package.",
        )
    })?;

    let chunk_size = validate_chunk_size_mib(sealed.header.chunk_size_mib)?;
    let mut plaintext = Vec::new();
    let mut cursor = std::io::Cursor::new(&sealed.ciphertext);
    decrypt_framed_stream(
        &mut cursor,
        &mut plaintext,
        &cek,
        chunk_size,
        &sealed.header.package_nonce,
    )?;

    Ok((plaintext, sig_valid))
}

/// Decrypts a password-protected `SealedEnvelope`.
///
/// # Errors
///
/// Returns [`SakErrorCode::EAuthFailed`] if passphrase is wrong or ciphertext tampered.
pub fn open_with_password(sealed: &SealedEnvelope, passphrase: &[u8]) -> SakResult<Vec<u8>> {
    validate_header_profile(&sealed.header)?;
    let actual_digest = hex::encode(crate::kdf::sha256(&sealed.ciphertext));
    if !crate::kdf::constant_time_eq(
        actual_digest.as_bytes(),
        sealed.header.ciphertext_sha256_hex.as_bytes(),
    ) {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Ciphertext digest check failed.",
        ));
    }

    let mut recovered_cek: Option<Zeroizing<[u8; 32]>> = None;
    for slot in &sealed.header.slots {
        if let EnvelopeSlot::Password {
            salt,
            argon_params,
            wrapped_cek,
        } = slot
        {
            let base = derive_argon2id_key(passphrase, salt, *argon_params)?;
            let kek = hkdf_sha256_32(Some(&sealed.header.package_nonce), &base[..], INFO_PW_KEK)?;
            if let Ok(cek) = unwrap_cek(&kek, wrapped_cek) {
                recovered_cek = Some(cek);
                break;
            }
        }
    }

    let cek = recovered_cek.ok_or_else(|| {
        SakError::new(
            SakErrorCode::EAuthFailed,
            "Passphrase did not unlock this package.",
        )
    })?;

    let chunk_size = validate_chunk_size_mib(sealed.header.chunk_size_mib)?;
    let mut plaintext = Vec::new();
    let mut cursor = std::io::Cursor::new(&sealed.ciphertext);
    decrypt_framed_stream(
        &mut cursor,
        &mut plaintext,
        &cek,
        chunk_size,
        &sealed.header.package_nonce,
    )?;

    Ok(plaintext)
}

fn validate_header_profile(header: &EnvelopeHeader) -> SakResult<()> {
    if header.version != 1 {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Unsupported container version (no silent downgrade allowed).",
        ));
    }
    if header.profile != PRODUCTION_PROFILE_ID {
        return Err(SakError::new(
            SakErrorCode::EProfileUnsupported,
            "Unsupported cryptographic profile (no silent downgrade allowed).",
        ));
    }
    Ok(())
}

/// Verifies embedded signature if present; returns `Some(true)` if valid, `Some(false)` if invalid, `None` if unsigned.
///
/// # Errors
///
/// Returns [`SakError`] if embedded verifying key is malformed.
pub fn verify_envelope_signature(sealed: &SealedEnvelope) -> SakResult<Option<bool>> {
    let Some(sig) = &sealed.header.signature else {
        return Ok(None);
    };
    let canonical = sealed.header.canonical_signing_bytes();
    let ok = verify_mldsa87(
        &sig.signer_vk_bytes,
        PQ1_SIG_CONTEXT,
        &canonical,
        &sig.signature_bytes,
    )?;
    Ok(Some(ok))
}
