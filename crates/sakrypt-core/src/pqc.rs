//! Post-quantum public-key primitives for profile `PQ1` (FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87).

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, KeyExport as DsaKeyExport, KeyInit as DsaKeyInit,
    MlDsa87, Signature as DsaSignature, SigningKey as DsaSigningKey,
    VerifyingKey as DsaVerifyingKey,
};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext as KemCiphertext, DecapsulationKey, EncapsulationKey, MlKem1024};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::kdf::{
    INFO_KEM_KEK, WRAPPED_KEY_LEN, fill_os_random, hkdf_sha256_32, unwrap_cek, wrap_cek,
};
use crate::{SakError, SakErrorCode, SakResult};

/// ML-KEM-1024 encapsulation key byte length (FIPS 203).
pub const MLKEM1024_EK_LEN: usize = 1568;
/// ML-KEM-1024 ciphertext byte length (FIPS 203).
pub const MLKEM1024_CT_LEN: usize = 1568;
/// ML-KEM-1024 compact seed byte length (`d || z`).
pub const MLKEM1024_SEED_LEN: usize = 64;

/// ML-DSA-87 verifying key byte length (FIPS 204).
pub const MLDSA87_VK_LEN: usize = 2592;
/// ML-DSA-87 signature byte length (FIPS 204).
pub const MLDSA87_SIG_LEN: usize = 4627;
/// ML-DSA-87 compact seed byte length (`xi`).
pub const MLDSA87_SEED_LEN: usize = 32;

/// Domain-separated ML-DSA-87 context string for SAKRYPT `PQ1` signatures.
pub const PQ1_SIG_CONTEXT: &[u8] = b"SAKRYPT/PQ1/SIG-V1";

/// Public identity bundle for a SAK ID (§8.2).
///
/// Separate ML-KEM-1024 (encryption) and ML-DSA-87 (signing) public keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicBundle {
    /// Serialization format version (`1`).
    pub format_version: u8,
    /// Unique 128-bit internal identifier (hex-encoded, 32 chars).
    pub internal_id_hex: String,
    /// ML-KEM-1024 encapsulation key bytes.
    pub kem_ek_bytes: Vec<u8>,
    /// ML-DSA-87 verifying key bytes.
    pub dsa_vk_bytes: Vec<u8>,
}

impl PublicBundle {
    /// Validates public key sizes and `internal_id_hex` formatting.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::EInvalidInput`] on malformed lengths or hex encoding.
    pub fn validate(&self) -> SakResult<()> {
        if self.format_version != 1 {
            return Err(SakError::new(
                SakErrorCode::EFormatVersion,
                "Unsupported public identity format version.",
            ));
        }
        let id_bytes = hex::decode(&self.internal_id_hex).map_err(|_| {
            SakError::new(
                SakErrorCode::EInvalidInput,
                "Invalid internal identity hex encoding.",
            )
        })?;
        if id_bytes.len() != 16 {
            return Err(SakError::new(
                SakErrorCode::EInvalidInput,
                "Internal identity ID must be 16 bytes.",
            ));
        }
        if self.kem_ek_bytes.len() != MLKEM1024_EK_LEN {
            return Err(SakError::new(
                SakErrorCode::EInvalidInput,
                "ML-KEM-1024 encapsulation key has invalid length.",
            ));
        }
        if self.dsa_vk_bytes.len() != MLDSA87_VK_LEN {
            return Err(SakError::new(
                SakErrorCode::EInvalidInput,
                "ML-DSA-87 verifying key has invalid length.",
            ));
        }
        // Validate encapsulation key can be parsed by FIPS 203 modulus checks.
        let ek_arr: &[u8; MLKEM1024_EK_LEN] =
            self.kem_ek_bytes.as_slice().try_into().map_err(|_| {
                SakError::new(
                    SakErrorCode::EInvalidInput,
                    "Invalid ML-KEM-1024 key slice.",
                )
            })?;
        EncapsulationKey::<MlKem1024>::new(ek_arr.into()).map_err(|_| {
            SakError::new(
                SakErrorCode::EInvalidInput,
                "ML-KEM-1024 encapsulation key failed FIPS 203 validation.",
            )
        })?;
        Ok(())
    }

    /// Computes canonical SHA-256 fingerprint (64 uppercase hex chars) over version, ID, and both public keys (§8.2).
    ///
    /// # Errors
    ///
    /// Returns an error if the bundle itself fails structural validation.
    pub fn fingerprint_hex(&self) -> SakResult<String> {
        self.validate()?;
        let id_bytes = hex::decode(&self.internal_id_hex)
            .map_err(|_| SakError::new(SakErrorCode::EInvalidInput, "Invalid identity ID hex."))?;

        let mut hasher = Sha256::new();
        hasher.update(b"SAKRYPT/SAKID/V1");
        hasher.update([self.format_version]);
        hasher.update(&id_bytes);
        hasher.update((self.kem_ek_bytes.len() as u32).to_be_bytes());
        hasher.update(&self.kem_ek_bytes);
        hasher.update((self.dsa_vk_bytes.len() as u32).to_be_bytes());
        hasher.update(&self.dsa_vk_bytes);
        let digest: [u8; 32] = hasher.finalize().into();
        Ok(hex::encode_upper(digest))
    }

    /// Computes the opaque HKDF-derived recipient token used by Privacy Mode (§8.8).
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ECrypto`] if HKDF fails.
    pub fn opaque_recipient_token(&self, package_nonce: &[u8; 16]) -> SakResult<[u8; 16]> {
        let fp = self.fingerprint_hex()?;
        let derived = hkdf_sha256_32(
            Some(package_nonce),
            fp.as_bytes(),
            crate::kdf::INFO_OPAQUE_RECIPIENT_ID,
        )?;
        let mut out = [0u8; 16];
        out.copy_from_slice(&derived[..16]);
        Ok(out)
    }
}

/// Secret seeds holding both independent keypairs for a single SAK ID (§8.2).
///
/// Zeroized automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IdentitySecretSeeds {
    /// 64-byte FIPS 203 ML-KEM-1024 seed (`d || z`).
    pub kem_seed: [u8; MLKEM1024_SEED_LEN],
    /// 32-byte FIPS 204 ML-DSA-87 seed (`xi`).
    pub dsa_seed: [u8; MLDSA87_SEED_LEN],
    /// 16-byte unique identity ID.
    pub internal_id: [u8; 16],
}

impl std::fmt::Debug for IdentitySecretSeeds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentitySecretSeeds")
            .field("internal_id", &hex::encode(self.internal_id))
            .field("kem_seed", &"[REDACTED]")
            .field("dsa_seed", &"[REDACTED]")
            .finish()
    }
}

impl IdentitySecretSeeds {
    /// Generates a brand new SAK ID with two independent OS-RNG seeds and derived public bundle.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ECrypto`] if OS RNG fails.
    pub fn generate_new() -> SakResult<(Self, PublicBundle)> {
        let mut kem_seed = Zeroizing::new([0u8; MLKEM1024_SEED_LEN]);
        let mut dsa_seed = Zeroizing::new([0u8; MLDSA87_SEED_LEN]);
        let mut internal_id = [0u8; 16];

        fill_os_random(&mut kem_seed[..])?;
        fill_os_random(&mut dsa_seed[..])?;
        fill_os_random(&mut internal_id)?;

        let seeds = Self {
            kem_seed: *kem_seed,
            dsa_seed: *dsa_seed,
            internal_id,
        };
        let bundle = seeds.public_bundle()?;
        Ok((seeds, bundle))
    }

    /// Reconstructs the deterministic public bundle from stored secret seeds.
    ///
    /// # Errors
    ///
    /// Returns [`SakErrorCode::ECrypto`] on key derivation errors.
    pub fn public_bundle(&self) -> SakResult<PublicBundle> {
        let dk = DecapsulationKey::<MlKem1024>::from_seed(self.kem_seed.into());
        let ek_bytes = dk.encapsulation_key().to_bytes();

        let sk = DsaSigningKey::<MlDsa87>::from_seed((&self.dsa_seed).into());
        let vk_bytes = sk.as_ref().to_bytes();

        Ok(PublicBundle {
            format_version: 1,
            internal_id_hex: hex::encode(self.internal_id),
            kem_ek_bytes: ek_bytes.as_slice().to_vec(),
            dsa_vk_bytes: vk_bytes.as_slice().to_vec(),
        })
    }
}

/// Output of encapsulating and wrapping a CEK for one recipient (RFC 9936 aligned).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientKemEnvelope {
    /// ML-KEM-1024 ciphertext (1568 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// AES-256-KW wrapped 256-bit CEK (40 bytes).
    pub wrapped_cek: Vec<u8>,
}

/// Encapsulates a shared secret to `recipient_ek_bytes` using ML-KEM-1024, derives a KEK via
/// domain-separated HKDF-SHA-256, and wraps `cek` using AES-256-KW (§8.1, §8.3, RFC 9936).
///
/// `context_salt` binds the recipient slot to the container/operation nonce.
///
/// # Errors
///
/// Returns [`SakErrorCode::EInvalidInput`] if `recipient_ek_bytes` is invalid, or
/// [`SakErrorCode::ECrypto`] on key wrapping errors.
pub fn kem_encapsulate_and_wrap(
    recipient_ek_bytes: &[u8],
    cek: &[u8; 32],
    context_salt: &[u8],
) -> SakResult<RecipientKemEnvelope> {
    let ek_arr: &[u8; MLKEM1024_EK_LEN] = recipient_ek_bytes.try_into().map_err(|_| {
        SakError::new(
            SakErrorCode::EInvalidInput,
            "Recipient ML-KEM-1024 public key length is invalid.",
        )
    })?;
    let ek = EncapsulationKey::<MlKem1024>::new(ek_arr.into()).map_err(|_| {
        SakError::new(
            SakErrorCode::EInvalidInput,
            "Recipient ML-KEM-1024 public key is malformed.",
        )
    })?;

    let (ct, shared_secret) = ek.encapsulate();
    let ss_zero: Zeroizing<[u8; 32]> = Zeroizing::new(shared_secret.into());
    let kek = hkdf_sha256_32(Some(context_salt), &ss_zero[..], INFO_KEM_KEK)?;
    let wrapped = wrap_cek(&kek, cek)?;

    Ok(RecipientKemEnvelope {
        kem_ciphertext: ct.as_slice().to_vec(),
        wrapped_cek: wrapped.to_vec(),
    })
}

/// Decapsulates `envelope.kem_ciphertext` with `kem_seed`, derives the HKDF KEK, and unwraps the CEK.
///
/// # Errors
///
/// Returns [`SakErrorCode::EInvalidInput`] on malformed ciphertext length or
/// [`SakErrorCode::EAuthFailed`] if AES-256-KW unwrapping fails (e.g. non-recipient key).
pub fn kem_decapsulate_and_unwrap(
    kem_seed: &[u8; MLKEM1024_SEED_LEN],
    envelope: &RecipientKemEnvelope,
    context_salt: &[u8],
) -> SakResult<Zeroizing<[u8; 32]>> {
    if envelope.wrapped_cek.len() != WRAPPED_KEY_LEN {
        return Err(SakError::new(
            SakErrorCode::EAuthFailed,
            "Recipient key package has invalid wrapped key length.",
        ));
    }
    let ct_arr: &[u8; MLKEM1024_CT_LEN] =
        envelope.kem_ciphertext.as_slice().try_into().map_err(|_| {
            SakError::new(
                SakErrorCode::EInvalidInput,
                "Recipient ML-KEM-1024 ciphertext length is invalid.",
            )
        })?;
    let ct: KemCiphertext<MlKem1024> = (*ct_arr).into();
    let dk = DecapsulationKey::<MlKem1024>::from_seed((*kem_seed).into());
    let shared_secret = dk.decapsulate(&ct);
    let ss_zero: Zeroizing<[u8; 32]> = Zeroizing::new(shared_secret.into());
    let kek = hkdf_sha256_32(Some(context_salt), &ss_zero[..], INFO_KEM_KEK)?;
    unwrap_cek(&kek, &envelope.wrapped_cek)
}

/// Signs `message` using ML-DSA-87 (randomized/hedged FIPS 204 signing) with domain context `context`.
///
/// # Errors
///
/// Returns [`SakErrorCode::EInvalidInput`] if `context.len() > 255` or [`SakErrorCode::ECrypto`] on signing failure.
pub fn sign_mldsa87(
    dsa_seed: &[u8; MLDSA87_SEED_LEN],
    context: &[u8],
    message: &[u8],
) -> SakResult<Vec<u8>> {
    if context.len() > 255 {
        return Err(SakError::new(
            SakErrorCode::EInvalidInput,
            "Signature context exceeds 255 bytes.",
        ));
    }
    let sk = DsaSigningKey::<MlDsa87>::from_seed(dsa_seed.into());
    let mut rng = rand::rng();
    let sig = sk
        .expanded_key()
        .sign_randomized(message, context, &mut rng)
        .map_err(|_| SakError::new(SakErrorCode::ECrypto, "ML-DSA-87 signing failed."))?;
    Ok(sig.encode().as_slice().to_vec())
}

/// Verifies an ML-DSA-87 signature against `vk_bytes`, `context`, and `message`.
///
/// # Errors
///
/// Returns [`SakErrorCode::EInvalidInput`] if `vk_bytes` has the wrong length.
pub fn verify_mldsa87(
    vk_bytes: &[u8],
    context: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> SakResult<bool> {
    if context.len() > 255 {
        return Ok(false);
    }
    let vk_arr: &[u8; MLDSA87_VK_LEN] = vk_bytes.try_into().map_err(|_| {
        SakError::new(
            SakErrorCode::EInvalidInput,
            "ML-DSA-87 verifying key length is invalid.",
        )
    })?;
    let sig_arr: &[u8; MLDSA87_SIG_LEN] = match signature_bytes.try_into() {
        Ok(arr) => arr,
        Err(_) => return Ok(false),
    };

    let enc_vk: &EncodedVerifyingKey<MlDsa87> = vk_arr.into();
    let vk = DsaVerifyingKey::<MlDsa87>::new(enc_vk);

    let enc_sig: &EncodedSignature<MlDsa87> = sig_arr.into();
    let Some(sig) = DsaSignature::<MlDsa87>::decode(enc_sig) else {
        return Ok(false);
    };

    Ok(vk.verify_with_context(message, context, &sig))
}
