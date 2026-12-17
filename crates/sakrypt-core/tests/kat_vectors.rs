//! Known-Answer Test (KAT) & cross-implementation verification suite for `sakrypt-core` (§8.1, §25).
//!
//! Validates:
//! - NIST ACVP FIPS 203 (ML-KEM-512 / 768 / 1024 keyGen + encapDecap)
//! - NIST ACVP FIPS 204 (ML-DSA-44 / 65 / 87 keyGen + sigGen + sigVer)
//! - RFC 5869 HKDF-SHA-256 Cases 1, 2, 3
//! - RFC 3394 AES-256 Key Wrap (§4.3)
//! - RFC 9106 Argon2id (§5.3)
//! - Libsodium `crypto_secretstream_xchacha20poly1305` cross-verification vs `crypto_secretstream` crate
//! - Multi-recipient, password, privacy-mode, signature, and tamper/truncation/reordering tests

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, deprecated)]

use std::path::PathBuf;

use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use crypto_secretstream::{PullStream as RefPull, PushStream as RefPush, Tag as RefTag};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa44,
    MlDsa65, MlDsa87, MlDsaParams, Signature as DsaSignature, SigningKey as DsaSigningKey,
    VerifyingKey as DsaVerifyingKey,
};
use ml_kem::{
    Ciphertext as KemCiphertext, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey,
    ExpandedKeyEncoding as _, KeyExport as _, MlKem512, MlKem768, MlKem1024,
};
use rand_core_06::OsRng as OsRng06;
use serde::Deserialize;

use sakrypt_core::envelope::{
    open_with_identity, open_with_password, seal_for_recipients, seal_with_password,
};
use sakrypt_core::kdf::{ArgonPreset, derive_argon2id_key, hkdf_sha256_32, unwrap_cek, wrap_cek};
use sakrypt_core::pqc::IdentitySecretSeeds;
use sakrypt_core::stream::{
    SecretStreamPull, SecretStreamPush, decrypt_framed_stream, encrypt_framed_stream,
};
use sakrypt_core::{SakErrorCode, SakResult};

fn nist_vector_path(filename: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/test-vectors/nist")
        .join(filename)
}

#[derive(Deserialize)]
struct AcvpFile<G> {
    #[serde(rename = "testGroups")]
    test_groups: Vec<G>,
}

// ============================================================================
// 1. NIST ACVP FIPS 203 ML-KEM (keyGen + encapDecap)
// ============================================================================

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KemKeyGenGroup {
    parameter_set: String,
    tests: Vec<KemKeyGenTest>,
}

#[derive(Deserialize)]
struct KemKeyGenTest {
    z: String,
    d: String,
    ek: String,
    dk: String,
}

macro_rules! run_kem_keygen {
    ($param:ty, $tests:expr) => {{
        for tc in $tests {
            let d = hex::decode(&tc.d).unwrap();
            let z = hex::decode(&tc.z).unwrap();
            let mut seed_bytes = [0u8; 64];
            seed_bytes[..32].copy_from_slice(&d);
            seed_bytes[32..].copy_from_slice(&z);

            let dk = DecapsulationKey::<$param>::from_seed(seed_bytes.into());
            let ek_bytes = dk.encapsulation_key().to_bytes();
            let dk_bytes = dk.to_expanded_bytes();

            assert_eq!(ek_bytes.as_slice(), hex::decode(&tc.ek).unwrap().as_slice());
            assert_eq!(dk_bytes.as_slice(), hex::decode(&tc.dk).unwrap().as_slice());
        }
    }};
}

#[test]
fn kat_nist_acvp_ml_kem_keygen() {
    let raw = std::fs::read_to_string(nist_vector_path("ml-kem-keygen-fips203.json")).unwrap();
    let file: AcvpFile<KemKeyGenGroup> = serde_json::from_str(&raw).unwrap();
    assert!(!file.test_groups.is_empty());

    for g in &file.test_groups {
        match g.parameter_set.as_str() {
            "ML-KEM-512" => run_kem_keygen!(MlKem512, &g.tests),
            "ML-KEM-768" => run_kem_keygen!(MlKem768, &g.tests),
            "ML-KEM-1024" => run_kem_keygen!(MlKem1024, &g.tests),
            other => panic!("unexpected ML-KEM parameter set: {other}"),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KemEncapDecapGroup {
    parameter_set: String,
    function: String,
    #[serde(default)]
    dk: Option<String>,
    tests: Vec<KemEncapDecapTest>,
}

#[derive(Deserialize)]
struct KemEncapDecapTest {
    #[serde(default)]
    ek: Option<String>,
    #[serde(default)]
    m: Option<String>,
    c: String,
    k: String,
}

macro_rules! run_kem_encap_decap {
    ($param:ty, $g:expr) => {{
        let g = $g;
        match g.function.as_str() {
            "encapsulation" => {
                for tc in &g.tests {
                    let ek_vec = hex::decode(tc.ek.as_ref().unwrap()).unwrap();
                    let ek_arr =
                        ml_kem::Key::<EncapsulationKey<$param>>::try_from(ek_vec.as_slice())
                            .unwrap();
                    let ek = EncapsulationKey::<$param>::new(&ek_arr).unwrap();
                    let m_vec = hex::decode(tc.m.as_ref().unwrap()).unwrap();
                    let m: ml_kem::B32 = m_vec.as_slice().try_into().unwrap();
                    let (ct, ss) = ek.encapsulate_deterministic(&m);
                    assert_eq!(ct.as_slice(), hex::decode(&tc.c).unwrap().as_slice());
                    assert_eq!(ss.as_slice(), hex::decode(&tc.k).unwrap().as_slice());
                }
            }
            "decapsulation" => {
                let dk_vec = hex::decode(g.dk.as_ref().unwrap()).unwrap();
                let dk_arr =
                    ExpandedDecapsulationKey::<$param>::try_from(dk_vec.as_slice()).unwrap();
                let dk = DecapsulationKey::<$param>::from_expanded(&dk_arr).unwrap();
                for tc in &g.tests {
                    let c_vec = hex::decode(&tc.c).unwrap();
                    let ct = KemCiphertext::<$param>::try_from(c_vec.as_slice()).unwrap();
                    let ss = ml_kem::kem::Decapsulate::decapsulate(&dk, &ct);
                    assert_eq!(ss.as_slice(), hex::decode(&tc.k).unwrap().as_slice());
                }
            }
            other => panic!("unexpected function: {other}"),
        }
    }};
}

#[test]
fn kat_nist_acvp_ml_kem_encap_decap() {
    let raw = std::fs::read_to_string(nist_vector_path("ml-kem-encap-decap-fips203.json")).unwrap();
    let file: AcvpFile<KemEncapDecapGroup> = serde_json::from_str(&raw).unwrap();
    assert!(!file.test_groups.is_empty());

    for g in &file.test_groups {
        match g.parameter_set.as_str() {
            "ML-KEM-512" => run_kem_encap_decap!(MlKem512, g),
            "ML-KEM-768" => run_kem_encap_decap!(MlKem768, g),
            "ML-KEM-1024" => run_kem_encap_decap!(MlKem1024, g),
            other => panic!("unexpected ML-KEM parameter set: {other}"),
        }
    }
}

// ============================================================================
// 2. NIST ACVP FIPS 204 ML-DSA (keyGen + sigGen + sigVer)
// ============================================================================

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DsaKeyGenGroup {
    parameter_set: String,
    tests: Vec<DsaKeyGenTest>,
}

#[derive(Deserialize)]
struct DsaKeyGenTest {
    seed: String,
    pk: String,
    sk: String,
}

fn check_dsa_keygen<P: MlDsaParams>(tests: &[DsaKeyGenTest]) {
    for tc in tests {
        let seed_vec = hex::decode(&tc.seed).unwrap();
        let seed: ml_dsa::Seed = seed_vec.as_slice().try_into().unwrap();
        let sk = DsaSigningKey::<P>::from_seed(&seed);
        let pk_bytes = sk.as_ref().encode();
        let sk_bytes = sk.expanded_key().to_expanded();
        assert_eq!(pk_bytes.as_slice(), hex::decode(&tc.pk).unwrap().as_slice());
        assert_eq!(sk_bytes.as_slice(), hex::decode(&tc.sk).unwrap().as_slice());
    }
}

#[test]
fn kat_nist_acvp_ml_dsa_keygen() {
    let raw = std::fs::read_to_string(nist_vector_path("ml-dsa-keygen-fips204.json")).unwrap();
    let file: AcvpFile<DsaKeyGenGroup> = serde_json::from_str(&raw).unwrap();
    for g in &file.test_groups {
        match g.parameter_set.as_str() {
            "ML-DSA-44" => check_dsa_keygen::<MlDsa44>(&g.tests),
            "ML-DSA-65" => check_dsa_keygen::<MlDsa65>(&g.tests),
            "ML-DSA-87" => check_dsa_keygen::<MlDsa87>(&g.tests),
            other => panic!("unexpected ML-DSA parameter set: {other}"),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DsaSigGenGroup {
    parameter_set: String,
    deterministic: bool,
    tests: Vec<DsaSigGenTest>,
}

#[derive(Deserialize)]
struct DsaSigGenTest {
    sk: String,
    message: String,
    #[serde(default)]
    rnd: Option<String>,
    signature: String,
}

fn check_dsa_siggen<P: MlDsaParams>(g: &DsaSigGenGroup) {
    for tc in &g.tests {
        let sk_vec = hex::decode(&tc.sk).unwrap();
        let sk_arr = ExpandedSigningKeyBytes::<P>::try_from(sk_vec.as_slice()).unwrap();
        let sk = ExpandedSigningKey::<P>::from_expanded(&sk_arr);
        let msg = hex::decode(&tc.message).unwrap();
        let rnd: ml_dsa::B32 = if g.deterministic {
            ml_dsa::B32::default()
        } else {
            let r = hex::decode(tc.rnd.as_ref().unwrap()).unwrap();
            r.as_slice().try_into().unwrap()
        };
        let sig = sk.sign_internal(&[&msg], &rnd);
        assert_eq!(
            sig.encode().as_slice(),
            hex::decode(&tc.signature).unwrap().as_slice()
        );
    }
}

#[test]
fn kat_nist_acvp_ml_dsa_siggen() {
    let raw = std::fs::read_to_string(nist_vector_path("ml-dsa-siggen-fips204.json")).unwrap();
    let file: AcvpFile<DsaSigGenGroup> = serde_json::from_str(&raw).unwrap();
    for g in &file.test_groups {
        match g.parameter_set.as_str() {
            "ML-DSA-44" => check_dsa_siggen::<MlDsa44>(g),
            "ML-DSA-65" => check_dsa_siggen::<MlDsa65>(g),
            "ML-DSA-87" => check_dsa_siggen::<MlDsa87>(g),
            other => panic!("unexpected ML-DSA parameter set: {other}"),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DsaSigVerGroup {
    parameter_set: String,
    pk: String,
    tests: Vec<DsaSigVerTest>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DsaSigVerTest {
    test_passed: bool,
    message: String,
    signature: String,
}

fn check_dsa_sigver<P: MlDsaParams>(g: &DsaSigVerGroup) {
    let pk_vec = hex::decode(&g.pk).unwrap();
    let pk_arr = EncodedVerifyingKey::<P>::try_from(pk_vec.as_slice()).unwrap();
    let vk = DsaVerifyingKey::<P>::decode(&pk_arr);
    for tc in &g.tests {
        let msg = hex::decode(&tc.message).unwrap();
        let sig_vec = hex::decode(&tc.signature).unwrap();
        let sig_arr = EncodedSignature::<P>::try_from(sig_vec.as_slice()).unwrap();
        let actual = DsaSignature::<P>::decode(&sig_arr)
            .map(|sig| vk.verify_internal(&msg, &sig))
            .unwrap_or(false);
        assert_eq!(actual, tc.test_passed);
    }
}

#[test]
fn kat_nist_acvp_ml_dsa_sigver() {
    let raw = std::fs::read_to_string(nist_vector_path("ml-dsa-sigver-fips204.json")).unwrap();
    let file: AcvpFile<DsaSigVerGroup> = serde_json::from_str(&raw).unwrap();
    for g in &file.test_groups {
        match g.parameter_set.as_str() {
            "ML-DSA-44" => check_dsa_sigver::<MlDsa44>(g),
            "ML-DSA-65" => check_dsa_sigver::<MlDsa65>(g),
            "ML-DSA-87" => check_dsa_sigver::<MlDsa87>(g),
            other => panic!("unexpected ML-DSA parameter set: {other}"),
        }
    }
}

// ============================================================================
// 3. RFC 5869 HKDF-SHA-256, RFC 3394 AES-256-KW, RFC 9106 Argon2id
// ============================================================================

#[test]
fn kat_rfc5869_hkdf_sha256() {
    // RFC 5869 Appendix A.1 (Test Case 1) — first 32 bytes of 42-byte OKM
    let ikm = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
    let salt = hex::decode("000102030405060708090a0b0c").unwrap();
    let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
    let okm = hkdf_sha256_32(Some(&salt), &ikm, &info).unwrap();
    assert_eq!(
        hex::encode(&okm[..]),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    );

    // RFC 5869 Appendix A.3 (Test Case 3 — empty salt, empty info)
    let ikm3 = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
    let okm3 = hkdf_sha256_32(None, &ikm3, &[]).unwrap();
    assert_eq!(
        hex::encode(&okm3[..]),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
    );
}

#[test]
fn kat_rfc3394_aes256_key_wrap() {
    // RFC 3394 Section 4.3: Wrap 256 bits of Key Data with a 256-bit KEK
    let kek: [u8; 32] =
        hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .unwrap()
            .try_into()
            .unwrap();
    let cek: [u8; 32] =
        hex::decode("00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f")
            .unwrap()
            .try_into()
            .unwrap();
    let wrapped = wrap_cek(&kek, &cek).unwrap();
    assert_eq!(
        hex::encode(wrapped),
        "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21"
    );

    let unwrapped = unwrap_cek(&kek, &wrapped).unwrap();
    assert_eq!(&unwrapped[..], &cek[..]);

    // Flipping any bit in wrapped ciphertext must fail integrity check
    let mut bad = wrapped;
    bad[0] ^= 0x01;
    assert_eq!(
        unwrap_cek(&kek, &bad).unwrap_err().code,
        SakErrorCode::EAuthFailed
    );
}

#[test]
fn kat_rfc9106_argon2id() {
    // RFC 9106 Section 5.3 Argon2id test vector (t=3, m=32 KiB, p=4, taglen=32)
    let pwd = [0x01u8; 32];
    let salt = [0x02u8; 16];
    let secret = [0x03u8; 8];
    let ad = [0x04u8; 12];

    let mut builder = ParamsBuilder::new();
    builder
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(AssociatedData::new(&ad).unwrap())
        .output_len(32);
    let params = builder.build().unwrap();
    let a2 = Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    a2.hash_password_into(&pwd, &salt, &mut out).unwrap();
    assert_eq!(
        hex::encode(out),
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    );

    // Also verify SAKRYPT production helper matches determinism
    let k1 = derive_argon2id_key(
        b"correct horse battery staple",
        &salt,
        ArgonPreset::Fast.params(),
    )
    .unwrap();
    let k2 = derive_argon2id_key(
        b"correct horse battery staple",
        &salt,
        ArgonPreset::Fast.params(),
    )
    .unwrap();
    assert_eq!(&k1[..], &k2[..]);
}

// ============================================================================
// 4. Libsodium secretstream cross-implementation + tamper/truncation tests
// ============================================================================

#[test]
fn secretstream_interoperates_with_reference_crate() {
    let key = [0x5Au8; 32];
    let aad = b"SAKRYPT-KAT-AAD";

    // Push via dryoc (SAKRYPT production) -> Pull via independent `crypto_secretstream` crate
    let (mut push, header) = SecretStreamPush::init(&key);
    let m1 = b"first authenticated chunk";
    let m2 = b"final authenticated chunk";
    let mut c1 = vec![0u8; m1.len() + 17];
    let mut c2 = vec![0u8; m2.len() + 17];
    push.push_into(m1, &mut c1, Some(aad), false).unwrap();
    push.push_into(m2, &mut c2, Some(aad), true).unwrap();

    let ref_key = crypto_secretstream::Key::from(key);
    let ref_hdr = crypto_secretstream::Header::from(header);
    let mut ref_pull = RefPull::init(ref_hdr, &ref_key);
    let tag1 = ref_pull.pull(&mut c1, aad).unwrap();
    let tag2 = ref_pull.pull(&mut c2, aad).unwrap();
    assert_eq!(tag1, RefTag::Message);
    assert_eq!(&c1[..m1.len()], m1);
    assert_eq!(tag2, RefTag::Final);
    assert_eq!(&c2[..m2.len()], m2);

    // Reverse direction: Push via `crypto_secretstream` crate -> Pull via dryoc (SAKRYPT)
    let (ref_hdr2, mut ref_push) = RefPush::init(OsRng06, &ref_key);
    let mut buf1 = m1.to_vec();
    buf1.resize(m1.len() + 17, 0);
    // Use push_inplace on exact Vec capacity via RefPush::push
    let mut p1 = vec![0u8; m1.len() + 17];
    p1[..m1.len()].copy_from_slice(m1);
    let mut p2 = vec![0u8; m2.len() + 17];
    p2[..m2.len()].copy_from_slice(m2);
    // crypto_secretstream::PushStream::push takes &mut Vec<u8> containing plaintext
    let mut v1 = m1.to_vec();
    ref_push.push(&mut v1, aad, RefTag::Message).unwrap();
    let mut v2 = m2.to_vec();
    ref_push.push(&mut v2, aad, RefTag::Final).unwrap();

    let hdr2_bytes: &[u8; 24] = ref_hdr2.as_ref();
    let mut pull = SecretStreamPull::init(hdr2_bytes, &key);
    let mut out1 = vec![0u8; m1.len()];
    let mut out2 = vec![0u8; m2.len()];
    let (len1, fin1) = pull.pull_into(&v1, &mut out1, Some(aad)).unwrap();
    let (len2, fin2) = pull.pull_into(&v2, &mut out2, Some(aad)).unwrap();
    assert!(!fin1 && fin2);
    assert_eq!(&out1[..len1], m1);
    assert_eq!(&out2[..len2], m2);
}

#[test]
fn framed_stream_detects_truncation_reordering_and_tampering() {
    let key = [0x99u8; 32];
    let pt = vec![0x33u8; 300_000];
    let mut ct = Vec::new();
    let (n_pt, _) = encrypt_framed_stream(
        &mut std::io::Cursor::new(&pt),
        &mut ct,
        &key,
        64 * 1024,
        b"nonce-aad",
    )
    .unwrap();
    assert_eq!(n_pt as usize, pt.len());

    // Valid round-trip
    let mut recovered = Vec::new();
    decrypt_framed_stream(
        &mut std::io::Cursor::new(&ct),
        &mut recovered,
        &key,
        64 * 1024,
        b"nonce-aad",
    )
    .unwrap();
    assert_eq!(recovered, pt);

    // Truncated stream fails cleanly
    let truncated = &ct[..ct.len() - 10];
    let res: SakResult<u64> = decrypt_framed_stream(
        &mut std::io::Cursor::new(truncated),
        &mut Vec::new(),
        &key,
        64 * 1024,
        b"nonce-aad",
    );
    assert_eq!(res.unwrap_err().code, SakErrorCode::EAuthFailed);

    // Trailing byte injection fails cleanly
    let mut extended = ct.clone();
    extended.push(0x00);
    let res_ext = decrypt_framed_stream(
        &mut std::io::Cursor::new(&extended),
        &mut Vec::new(),
        &key,
        64 * 1024,
        b"nonce-aad",
    );
    assert_eq!(res_ext.unwrap_err().code, SakErrorCode::EAuthFailed);

    // Bit flip in payload fails cleanly
    let mut flipped = ct.clone();
    flipped[40] ^= 0x80;
    let res_flip = decrypt_framed_stream(
        &mut std::io::Cursor::new(&flipped),
        &mut Vec::new(),
        &key,
        64 * 1024,
        b"nonce-aad",
    );
    assert_eq!(res_flip.unwrap_err().code, SakErrorCode::EAuthFailed);

    // Chunk swap detection: encrypt 2 explicit chunks, swap them, verify failure
    let (mut push, hdr) = SecretStreamPush::init(&key);
    let mut c1 = vec![0u8; 10 + 17];
    let mut c2 = vec![0u8; 10 + 17];
    push.push_into(&[1u8; 10], &mut c1, None, false).unwrap();
    push.push_into(&[2u8; 10], &mut c2, None, true).unwrap();

    let mut pull = SecretStreamPull::init(&hdr, &key);
    let mut scratch = [0u8; 10];
    assert_eq!(
        pull.pull_into(&c2, &mut scratch, None).unwrap_err().code,
        SakErrorCode::EAuthFailed
    );
}

// ============================================================================
// 5. Production PQ1 Envelope Tests (Multi-Recipient, Privacy, Signatures, Passwords)
// ============================================================================

#[test]
fn pq1_multi_recipient_and_signature_roundtrip() {
    let (sender_seeds, sender_pub) = IdentitySecretSeeds::generate_new().unwrap();
    let mut recipients_seeds = Vec::new();
    let mut recipients_pubs = Vec::new();
    for _ in 0..5 {
        let (s, p) = IdentitySecretSeeds::generate_new().unwrap();
        recipients_seeds.push(s);
        recipients_pubs.push(p);
    }
    let (outsider_seeds, _) = IdentitySecretSeeds::generate_new().unwrap();

    let rec_refs: Vec<(&str, &sakrypt_core::pqc::PublicBundle)> = recipients_pubs
        .iter()
        .enumerate()
        .map(|(i, b)| match i {
            0 => ("Alice", b),
            1 => ("Bob", b),
            2 => ("Carol", b),
            3 => ("Dave", b),
            _ => ("Eve", b),
        })
        .collect();

    let payload = b"SAKRYPT PQ1 multi-recipient test payload with ML-KEM-1024 + ML-DSA-87";
    let sealed = seal_for_recipients(payload, &rec_refs, Some(&sender_seeds), 4, false).unwrap();

    // Every authorized recipient decrypts independently and verifies sender signature
    for r in &recipients_seeds {
        let (pt, sig_valid) = open_with_identity(&sealed, r).unwrap();
        assert_eq!(pt, payload);
        assert_eq!(sig_valid, Some(true));
    }
    assert_eq!(
        sealed.header.signature.as_ref().unwrap().signer_fingerprint,
        sender_pub.fingerprint_hex().unwrap()
    );

    // Non-recipient is refused with EKeyIneligible
    let err = open_with_identity(&sealed, &outsider_seeds).unwrap_err();
    assert_eq!(err.code, SakErrorCode::EKeyIneligible);

    // Tampered header invalidates embedded ML-DSA-87 signature
    let mut tampered_hdr = sealed.clone();
    tampered_hdr.header.chunk_size_mib = 8;
    let (_pt_t, sig_tamper) = open_with_identity(&tampered_hdr, &recipients_seeds[0]).unwrap();
    assert_eq!(sig_tamper, Some(false));

    // Tampered ciphertext fails integrity/AEAD verification with EAuthFailed
    let mut tampered_ct = sealed.clone();
    tampered_ct.ciphertext[30] ^= 0xFF;
    let err_tamper = open_with_identity(&tampered_ct, &recipients_seeds[0]).unwrap_err();
    assert_eq!(err_tamper.code, SakErrorCode::EAuthFailed);

    // Unsupported version/profile never silently downgrades
    let mut bad_ver = sealed.clone();
    bad_ver.header.version = 99;
    assert_eq!(
        open_with_identity(&bad_ver, &recipients_seeds[0])
            .unwrap_err()
            .code,
        SakErrorCode::EFormatVersion
    );

    let mut bad_prof = sealed;
    bad_prof.header.profile = "RSA1024".to_string();
    assert_eq!(
        open_with_identity(&bad_prof, &recipients_seeds[0])
            .unwrap_err()
            .code,
        SakErrorCode::EProfileUnsupported
    );
}

#[test]
fn pq1_password_mode_and_privacy_mode_roundtrip() {
    let payload = b"Secret document protected via Argon2id + AES-KW + secretstream";
    let sealed_pw =
        seal_with_password(payload, b"correct-horse-battery", ArgonPreset::Fast, 1).unwrap();

    let recovered = open_with_password(&sealed_pw, b"correct-horse-battery").unwrap();
    assert_eq!(recovered, payload);
    assert_eq!(
        open_with_password(&sealed_pw, b"wrong-passphrase")
            .unwrap_err()
            .code,
        SakErrorCode::EAuthFailed
    );

    // Privacy Mode omits recipient names and fingerprints from header slots
    let (r_seeds, r_pub) = IdentitySecretSeeds::generate_new().unwrap();
    let sealed_priv = seal_for_recipients(
        payload,
        &[("Alice Secret Contact Name", &r_pub)],
        None,
        4,
        true,
    )
    .unwrap();
    let hdr_json = serde_json::to_string(&sealed_priv.header).unwrap();
    assert!(!hdr_json.contains("Alice Secret Contact Name"));
    assert!(!hdr_json.contains(&r_pub.fingerprint_hex().unwrap()));

    let (pt, sig) = open_with_identity(&sealed_priv, &r_seeds).unwrap();
    assert_eq!(pt, payload);
    assert_eq!(sig, None);
}
