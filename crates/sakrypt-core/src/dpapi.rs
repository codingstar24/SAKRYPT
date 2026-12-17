//! Private key at-rest protection using Windows DPAPI plus optional Argon2id wrapping (§8.10, §24).

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::kdf::{
    ARGON2_SALT_LEN, ArgonParamsSpec, ArgonPreset, INFO_BACKUP_KEK, derive_argon2id_key,
    fill_os_random, hkdf_sha256_32,
};
use crate::pqc::{IdentitySecretSeeds, MLDSA87_SEED_LEN, MLKEM1024_SEED_LEN};
use crate::stream::{SecretStreamPull, SecretStreamPush};
use crate::{SakError, SakErrorCode, SakResult};

const DPAPI_ENTROPY: &[u8] = b"SAKRYPT/DPAPI/KEY-V1";
const KEYSTORE_MAGIC: &[u8; 8] = b"SAKKST01";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeystoreEnvelope {
    version: u8,
    passphrase_protected: bool,
    salt: Option<Vec<u8>>,
    argon_params: Option<ArgonParamsSpec>,
    stream_header: Option<Vec<u8>>,
    dpapi_or_inner_blob: Vec<u8>,
}

/// Serializes `IdentitySecretSeeds` into `internal_id(16) || kem_seed(64) || dsa_seed(32)` (112 bytes).
fn encode_seeds(seeds: &IdentitySecretSeeds) -> Zeroizing<Vec<u8>> {
    let mut raw = Zeroizing::new(Vec::with_capacity(
        16 + MLKEM1024_SEED_LEN + MLDSA87_SEED_LEN,
    ));
    raw.extend_from_slice(&seeds.internal_id);
    raw.extend_from_slice(&seeds.kem_seed);
    raw.extend_from_slice(&seeds.dsa_seed);
    raw
}

fn decode_seeds(raw: &[u8]) -> SakResult<IdentitySecretSeeds> {
    let expected = 16 + MLKEM1024_SEED_LEN + MLDSA87_SEED_LEN;
    if raw.len() != expected {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Stored private key material has invalid length.",
        ));
    }
    let mut internal_id = [0u8; 16];
    let mut kem_seed = [0u8; MLKEM1024_SEED_LEN];
    let mut dsa_seed = [0u8; MLDSA87_SEED_LEN];
    internal_id.copy_from_slice(&raw[..16]);
    kem_seed.copy_from_slice(&raw[16..16 + MLKEM1024_SEED_LEN]);
    dsa_seed.copy_from_slice(&raw[16 + MLKEM1024_SEED_LEN..]);
    Ok(IdentitySecretSeeds {
        kem_seed,
        dsa_seed,
        internal_id,
    })
}

/// Protects raw bytes with Windows DPAPI (`CryptProtectData`), scoped to the current Windows user.
///
/// # Errors
///
/// Returns [`SakErrorCode::EInvalidInput`] if `plaintext` exceeds `u32::MAX` bytes,
/// or [`SakErrorCode::ECrypto`] if the Windows DPAPI call fails.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn dpapi_protect(plaintext: &[u8]) -> SakResult<Vec<u8>> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len()).map_err(|_| {
            SakError::new(SakErrorCode::EInvalidInput, "DPAPI input buffer too large.")
        })?,
        pbData: plaintext.as_ptr().cast_mut(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(DPAPI_ENTROPY.len()).unwrap_or(0),
        pbData: DPAPI_ENTROPY.as_ptr().cast_mut(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB::default();

    // SAFETY: `data_in` and `entropy_blob` point to valid immutable byte slices for the duration
    // of the synchronous Win32 `CryptProtectData` call. `pbData` allocated by Windows is copied
    // immediately and freed via `LocalFree` before returning.
    unsafe {
        CryptProtectData(
            &data_in,
            None,
            Some(&entropy_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
        .map_err(|_| {
            SakError::new(
                SakErrorCode::ECrypto,
                "Windows DPAPI protection failed for private key material.",
            )
        })?;

        let slice = std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
        let result = slice.to_vec();
        let _ = LocalFree(Some(HLOCAL(data_out.pbData.cast())));
        Ok(result)
    }
}

/// Unprotects Windows DPAPI ciphertext (`CryptUnprotectData`), returning zeroizing plaintext.
///
/// # Errors
///
/// Returns [`SakErrorCode::EInvalidInput`] if `ciphertext` exceeds `u32::MAX` bytes,
/// or [`SakErrorCode::EAuthFailed`] if DPAPI cannot unwrap the blob under the current user.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn dpapi_unprotect(ciphertext: &[u8]) -> SakResult<Zeroizing<Vec<u8>>> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len())
            .map_err(|_| SakError::new(SakErrorCode::EInvalidInput, "DPAPI blob too large."))?,
        pbData: ciphertext.as_ptr().cast_mut(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(DPAPI_ENTROPY.len()).unwrap_or(0),
        pbData: DPAPI_ENTROPY.as_ptr().cast_mut(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB::default();

    // SAFETY: `data_in` and `entropy_blob` point to valid byte slices during `CryptUnprotectData`.
    // The Win32-allocated plaintext buffer is copied into `Zeroizing<Vec<u8>>`, scrubbed in place,
    // and released with `LocalFree`.
    unsafe {
        CryptUnprotectData(
            &data_in,
            None,
            Some(&entropy_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
        .map_err(|_| {
            SakError::new(
                SakErrorCode::EAuthFailed,
                "Windows DPAPI failed to unlock key (bound to another Windows user or machine).",
            )
        })?;

        let out_ptr = data_out.pbData;
        let out_len = data_out.cbData as usize;
        let slice = std::slice::from_raw_parts_mut(out_ptr, out_len);
        let result = Zeroizing::new(slice.to_vec());
        slice.zeroize();
        let _ = LocalFree(Some(HLOCAL(out_ptr.cast())));
        Ok(result)
    }
}

/// Seals `IdentitySecretSeeds` into an at-rest keystore blob protected by Windows DPAPI
/// and an optional Argon2id passphrase layer (§8.10).
///
/// # Errors
///
/// Returns [`SakError`] if encryption or DPAPI fails.
pub fn seal_identity_blob(
    seeds: &IdentitySecretSeeds,
    passphrase: Option<&[u8]>,
) -> SakResult<Vec<u8>> {
    let raw = encode_seeds(seeds);

    let env = if let Some(pwd) = passphrase.filter(|p| !p.is_empty()) {
        let mut salt = [0u8; ARGON2_SALT_LEN];
        fill_os_random(&mut salt)?;
        let spec = ArgonPreset::Standard.params();
        let base = derive_argon2id_key(pwd, &salt, spec)?;
        let key = hkdf_sha256_32(Some(&salt), &base[..], INFO_BACKUP_KEK)?;

        let (mut push, header) = SecretStreamPush::init(&key);
        let mut ct = Zeroizing::new(vec![0u8; raw.len() + crate::stream::STREAM_ABYTES]);
        push.push_into(&raw, &mut ct, Some(DPAPI_ENTROPY), true)?;
        let dpapi_blob = dpapi_protect(&ct)?;

        KeystoreEnvelope {
            version: 1,
            passphrase_protected: true,
            salt: Some(salt.to_vec()),
            argon_params: Some(spec),
            stream_header: Some(header.to_vec()),
            dpapi_or_inner_blob: dpapi_blob,
        }
    } else {
        let dpapi_blob = dpapi_protect(&raw)?;
        KeystoreEnvelope {
            version: 1,
            passphrase_protected: false,
            salt: None,
            argon_params: None,
            stream_header: None,
            dpapi_or_inner_blob: dpapi_blob,
        }
    };

    let json = serde_json::to_vec(&env)
        .map_err(|_| SakError::new(SakErrorCode::EStorage, "Failed to serialize keystore blob."))?;
    let mut out = Vec::with_capacity(KEYSTORE_MAGIC.len() + json.len());
    out.extend_from_slice(KEYSTORE_MAGIC);
    out.extend_from_slice(&json);
    Ok(out)
}

/// Unseals an at-rest keystore blob via DPAPI (+ Argon2id passphrase if configured).
///
/// # Errors
///
/// Returns [`SakErrorCode::EAuthFailed`] if passphrase is missing/wrong or DPAPI fails.
pub fn open_identity_blob(
    blob: &[u8],
    passphrase: Option<&[u8]>,
) -> SakResult<IdentitySecretSeeds> {
    if !blob.starts_with(KEYSTORE_MAGIC) {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Unrecognized keystore blob format.",
        ));
    }
    let env: KeystoreEnvelope =
        serde_json::from_slice(&blob[KEYSTORE_MAGIC.len()..]).map_err(|_| {
            SakError::new(
                SakErrorCode::EStorage,
                "Keystore metadata could not be parsed.",
            )
        })?;
    if env.version != 1 {
        return Err(SakError::new(
            SakErrorCode::EFormatVersion,
            "Unsupported keystore blob version.",
        ));
    }

    let inner = dpapi_unprotect(&env.dpapi_or_inner_blob)?;
    if env.passphrase_protected {
        let pwd = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| {
            SakError::new(
                SakErrorCode::EAuthFailed,
                "This SAK ID requires its secondary protection passphrase.",
            )
        })?;
        let salt = env.salt.as_deref().ok_or_else(|| {
            SakError::new(SakErrorCode::EStorage, "Missing Argon2id salt in keystore.")
        })?;
        let spec = env.argon_params.ok_or_else(|| {
            SakError::new(
                SakErrorCode::EStorage,
                "Missing Argon2id params in keystore.",
            )
        })?;
        let hdr_slice = env.stream_header.as_deref().ok_or_else(|| {
            SakError::new(
                SakErrorCode::EStorage,
                "Missing secretstream header in keystore.",
            )
        })?;
        let hdr: [u8; 24] = hdr_slice.try_into().map_err(|_| {
            SakError::new(SakErrorCode::EStorage, "Invalid secretstream header size.")
        })?;

        let base = derive_argon2id_key(pwd, salt, spec)?;
        let key = hkdf_sha256_32(Some(salt), &base[..], INFO_BACKUP_KEK)?;
        let mut pull = SecretStreamPull::init(&hdr, &key);
        let mut raw = Zeroizing::new(vec![0u8; inner.len()]);
        let (pt_len, is_final) = pull.pull_into(&inner, &mut raw, Some(DPAPI_ENTROPY))?;
        if !is_final {
            return Err(SakError::new(
                SakErrorCode::EAuthFailed,
                "Keystore stream lacked final authentication tag.",
            ));
        }
        decode_seeds(&raw[..pt_len])
    } else {
        decode_seeds(&inner)
    }
}
