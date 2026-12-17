//! Key derivation (HKDF-SHA-256, Argon2id), AES-256 Key Wrap, hashing, and CSPRNG helpers.

use aes_kw::KeyInit as KwKeyInit;
use aes_kw::KwAes256;
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sha3::Sha3_256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{SakError, SakErrorCode, SakResult};

/// Domain-separation info string for KEM-established KEKs in profile `PQ1` (§8.3).
pub const INFO_KEM_KEK: &[u8] = b"SAKRYPT/PQ1/KEM-KEK";
/// Domain-separation info string for Argon2id password-mode KEKs.
pub const INFO_PW_KEK: &[u8] = b"SAKRYPT/PQ1/PW-KEK";
/// Domain-separation info string for Privacy Mode opaque recipient labels (§8.8).
pub const INFO_OPAQUE_RECIPIENT_ID: &[u8] = b"SAKRYPT/PQ1/OPAQUE-ID";
/// Domain-separation info string for Secure Vault KEKs (§8.9).
pub const INFO_VAULT_KEK: &[u8] = b"SAKRYPT/PQ1/VAULT-KEK";
/// Domain-separation info string for Key Guardian `.sakkey` backup KEKs (§8.10).
pub const INFO_BACKUP_KEK: &[u8] = b"SAKRYPT/PQ1/KEYBACKUP-KEK";

/// Salt length in bytes for Argon2id key derivation (§8.4).
pub const ARGON2_SALT_LEN: usize = 16;

/// Wrapped 256-bit CEK length produced by RFC 3394 AES-256-KW (32 + 8 = 40 bytes).
pub const WRAPPED_KEY_LEN: usize = 40;

/// Argon2id hardness presets exposed in Settings (§8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ArgonPreset {
    /// Interactive fast preset (64 MiB, t=2, p=1) for low-RAM devices.
    Fast,
    /// Default balanced preset (256 MiB, t=3, p=2) matching §8.4 (~0.5s+ on mid-range hardware).
    #[default]
    Standard,
    /// High-cost preset (512 MiB, t=4, p=2) for offline high-risk backups.
    Paranoid,
}

/// Explicit Argon2id parameters stored in container/vault headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArgonParamsSpec {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Time cost (iterations).
    pub t_cost: u32,
    /// Parallelism degree (lanes).
    pub p_cost: u32,
}

impl ArgonPreset {
    /// Maps a named preset to concrete RFC 9106 parameters.
    #[must_use]
    pub const fn params(self) -> ArgonParamsSpec {
        match self {
            Self::Fast => ArgonParamsSpec {
                m_cost_kib: 64 * 1024,
                t_cost: 2,
                p_cost: 1,
            },
            Self::Standard => ArgonParamsSpec {
                m_cost_kib: 256 * 1024,
                t_cost: 4,
                p_cost: 2,
            },
            Self::Paranoid => ArgonParamsSpec {
                m_cost_kib: 512 * 1024,
                t_cost: 4,
                p_cost: 2,
            },
        }
    }
}

/// Fills `dest` using the operating system cryptographic RNG (`getrandom`).
///
/// # Errors
///
/// Returns [`SakErrorCode::ECrypto`] if the OS RNG reports a failure.
pub fn fill_os_random(dest: &mut [u8]) -> SakResult<()> {
    getrandom::fill(dest).map_err(|_| {
        SakError::new(
            SakErrorCode::ECrypto,
            "Operating system random number generator failed.",
        )
    })
}

/// Generates a fresh 256-bit random key protected inside [`Zeroizing`].
///
/// # Errors
///
/// Returns [`SakErrorCode::ECrypto`] if OS RNG fails.
pub fn random_256() -> SakResult<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    fill_os_random(&mut key[..])?;
    Ok(key)
}

/// Computes SHA-256 over `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes SHA3-256 over `data`.
#[must_use]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Constant-time slice equality check.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Derives a 256-bit subkey via HKDF-SHA-256 (RFC 5869).
///
/// # Errors
///
/// Returns [`SakErrorCode::ECrypto`] if HKDF output expansion fails.
pub fn hkdf_sha256_32(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
) -> SakResult<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut out[..])
        .map_err(|_| SakError::new(SakErrorCode::ECrypto, "HKDF-SHA-256 key derivation failed."))?;
    Ok(out)
}

/// Derives a 256-bit key-encryption key from a passphrase using Argon2id v0x13.
///
/// # Errors
///
/// Returns [`SakErrorCode::EInvalidInput`] if parameters are invalid or
/// [`SakErrorCode::ECrypto`] if Argon2id fails.
pub fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8],
    spec: ArgonParamsSpec,
) -> SakResult<Zeroizing<[u8; 32]>> {
    if salt.len() < 8 {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Argon2id salt must be at least 8 bytes.",
        ));
    }
    if !(1024..=2 * 1024 * 1024).contains(&spec.m_cost_kib)
        || !(1..=64).contains(&spec.t_cost)
        || !(1..=16).contains(&spec.p_cost)
    {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Argon2id cost parameters are outside safe bounds.",
        ));
    }

    let params = Params::new(spec.m_cost_kib, spec.t_cost, spec.p_cost, Some(32))
        .map_err(|_| SakError::new(SakErrorCode::EInvalidInput, "Invalid Argon2id parameters."))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, &mut out[..])
        .map_err(|_| SakError::new(SakErrorCode::ECrypto, "Argon2id key derivation failed."))?;
    Ok(out)
}

/// Wraps a 32-byte Content Encryption Key under a 32-byte Key Encryption Key using RFC 3394 AES-256-KW.
///
/// # Errors
///
/// Returns [`SakErrorCode::ECrypto`] on cipher failure.
pub fn wrap_cek(kek: &[u8; 32], cek: &[u8; 32]) -> SakResult<[u8; WRAPPED_KEY_LEN]> {
    let kw = KwAes256::new(kek.into());
    let mut out = [0u8; WRAPPED_KEY_LEN];
    kw.wrap_key(cek, &mut out)
        .map_err(|_| SakError::new(SakErrorCode::ECrypto, "AES-256 Key Wrap failed."))?;
    Ok(out)
}

/// Unwraps a 40-byte AES-256-KW ciphertext into a 32-byte CEK, verifying the RFC 3394 integrity check.
///
/// # Errors
///
/// Returns [`SakErrorCode::EAuthFailed`] if the key integrity check fails.
pub fn unwrap_cek(kek: &[u8; 32], wrapped: &[u8]) -> SakResult<Zeroizing<[u8; 32]>> {
    if wrapped.len() != WRAPPED_KEY_LEN {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Wrapped key length is invalid.",
        ));
    }
    let kw = KwAes256::new(kek.into());
    let mut out = Zeroizing::new([0u8; 32]);
    kw.unwrap_key(wrapped, &mut out[..]).map_err(|_| {
        SakError::new(
            SakErrorCode::EAuthFailed,
            "Key unwrap integrity check failed (wrong key or tampered package).",
        )
    })?;
    Ok(out)
}
