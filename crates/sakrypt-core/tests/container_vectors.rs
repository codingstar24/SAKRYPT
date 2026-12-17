#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Interoperability tests verifying committed `.sak` v1, `.saksig`, and `.sakpub` test vectors
//! in `tests/test-vectors/sak-v1/` (§25, §28 Phase 4).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use sakrypt_core::container::{
    DecryptContainerParams, OverwritePolicy, SignatureOutcome, decrypt_container, inspect_package,
};
use sakrypt_core::pqc::IdentitySecretSeeds;
use sakrypt_core::sakpub::SakPubEnvelope;
use sakrypt_core::signatures::{verify_embedded_sak_signature, verify_file_detached};
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorSeedsJson {
    internal_id_hex: String,
    kem_seed_hex: String,
    dsa_seed_hex: String,
    fingerprint: String,
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> std::io::Result<Self> {
        let dir = std::env::temp_dir().join(format!("sakrypt_vec_{}_{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/test-vectors/sak-v1")
}

fn load_vector_alice_seeds(dir: &Path) -> (IdentitySecretSeeds, String) {
    let raw = std::fs::read_to_string(dir.join("vector_alice_seeds.json")).unwrap();
    let parsed: VectorSeedsJson = serde_json::from_str(&raw).unwrap();
    let id_vec = hex::decode(&parsed.internal_id_hex).unwrap();
    let kem_vec = hex::decode(&parsed.kem_seed_hex).unwrap();
    let dsa_vec = hex::decode(&parsed.dsa_seed_hex).unwrap();

    let seeds = IdentitySecretSeeds {
        internal_id: id_vec.try_into().unwrap(),
        kem_seed: kem_vec.try_into().unwrap(),
        dsa_seed: dsa_vec.try_into().unwrap(),
    };
    (seeds, parsed.fingerprint)
}

#[test]
fn committed_sak_v1_test_vectors_decrypt_and_verify() {
    let vdir = vectors_dir();
    let expected_payload = std::fs::read(vdir.join("sample_payload.txt")).unwrap();
    let alice_sakpub_raw = std::fs::read_to_string(vdir.join("vector_alice.sakpub")).unwrap();
    let alice_env = SakPubEnvelope::from_sakpub_json(&alice_sakpub_raw).unwrap();
    let (seeds, expected_fp) = load_vector_alice_seeds(&vdir);
    assert_eq!(alice_env.fingerprint, expected_fp);
    assert_eq!(
        seeds.public_bundle().unwrap().fingerprint_hex().unwrap(),
        expected_fp
    );

    let cancel = Arc::new(AtomicBool::new(false));

    // 1. Personal 1-recipient container
    {
        let out = TempDir::new("r1").unwrap();
        let res = decrypt_container(
            &DecryptContainerParams {
                package_path: vdir.join("recipient_1.sak"),
                output_dir: out.path().to_path_buf(),
                identity: Some(seeds.clone()),
                password: None,
                overwrite_policy: OverwritePolicy::Rename,
            },
            None,
            "tv-1",
            &cancel,
            |_| {},
        )
        .unwrap();
        assert_eq!(res.signature_outcome, SignatureOutcome::Unsigned);
        assert_eq!(
            std::fs::read(out.path().join("sample_payload.txt")).unwrap(),
            expected_payload
        );
    }

    // 2. Argon2id password container
    {
        let out = TempDir::new("pw").unwrap();
        decrypt_container(
            &DecryptContainerParams {
                package_path: vdir.join("password_argon2_fast.sak"),
                output_dir: out.path().to_path_buf(),
                identity: None,
                password: Some(Zeroizing::new(
                    "sakrypt-v1-test-vector-passphrase".to_string(),
                )),
                overwrite_policy: OverwritePolicy::Rename,
            },
            None,
            "tv-2",
            &cancel,
            |_| {},
        )
        .unwrap();
        assert_eq!(
            std::fs::read(out.path().join("sample_payload.txt")).unwrap(),
            expected_payload
        );
    }

    // 3. Embedded ML-DSA-87 signed container
    {
        let sig_res = verify_embedded_sak_signature(
            &vdir.join("signed_embedded.sak"),
            Some(&expected_fp),
            None,
        )
        .unwrap();
        assert_eq!(sig_res.outcome, SignatureOutcome::ValidUnverified);
        let out = TempDir::new("sig").unwrap();
        let dec = decrypt_container(
            &DecryptContainerParams {
                package_path: vdir.join("signed_embedded.sak"),
                output_dir: out.path().to_path_buf(),
                identity: Some(seeds.clone()),
                password: None,
                overwrite_policy: OverwritePolicy::Rename,
            },
            None,
            "tv-3",
            &cancel,
            |_| {},
        )
        .unwrap();
        assert_eq!(dec.signature_outcome, SignatureOutcome::ValidUnverified);
        assert_eq!(
            std::fs::read(out.path().join("sample_payload.txt")).unwrap(),
            expected_payload
        );
    }

    // 4. Privacy Mode + 64 KiB padding container
    {
        let priv_sak = vdir.join("privacy_padded_64kb.sak");
        assert_eq!(std::fs::metadata(&priv_sak).unwrap().len() % (64 * 1024), 0);
        let insp = inspect_package(&priv_sak, None).unwrap();
        assert!(insp.privacy_mode);
        let out = TempDir::new("priv").unwrap();
        decrypt_container(
            &DecryptContainerParams {
                package_path: priv_sak,
                output_dir: out.path().to_path_buf(),
                identity: Some(seeds.clone()),
                password: None,
                overwrite_policy: OverwritePolicy::Rename,
            },
            None,
            "tv-4",
            &cancel,
            |_| {},
        )
        .unwrap();
        assert_eq!(
            std::fs::read(out.path().join("sample_payload.txt")).unwrap(),
            expected_payload
        );
    }

    // 5. Multi-recipient (6 slots: Alice + 5 recipients) container
    {
        let multi_sak = vdir.join("multi_5_recipients.sak");
        let insp = inspect_package(&multi_sak, None).unwrap();
        assert_eq!(insp.recipient_count, 6);
        let out = TempDir::new("multi").unwrap();
        decrypt_container(
            &DecryptContainerParams {
                package_path: multi_sak,
                output_dir: out.path().to_path_buf(),
                identity: Some(seeds),
                password: None,
                overwrite_policy: OverwritePolicy::Rename,
            },
            None,
            "tv-5",
            &cancel,
            |_| {},
        )
        .unwrap();
        assert_eq!(
            std::fs::read(out.path().join("sample_payload.txt")).unwrap(),
            expected_payload
        );
    }

    // 6. Detached .saksig verification
    let detached = verify_file_detached(
        &vdir.join("sample_payload.txt"),
        &vdir.join("sample_payload.txt.saksig"),
        Some(&expected_fp),
        None,
    )
    .unwrap();
    assert_eq!(detached.outcome, SignatureOutcome::ValidUnverified);
}
