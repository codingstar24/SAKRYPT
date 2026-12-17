#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Phase 3 integration tests: Two-machine `.sakpub` + `.sak` sharing, multi-recipient
//! isolation, folder hierarchies, collision-safe restore, detached `.saksig` & embedded `.sak`
//! ML-DSA-87 signatures, Privacy Mode metadata scrubbing + padding, and tamper/downgrade resistance.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use sakrypt_core::SakErrorCode;
use sakrypt_core::container::{
    DecryptContainerParams, EncryptContainerParams, OverwritePolicy, PrivacyPaddingBucket,
    SignatureOutcome, decrypt_container, encrypt_to_container, inspect_package,
    parse_container_file,
};
use sakrypt_core::identity::IdentityManager;
use sakrypt_core::kdf::ArgonPreset;
use sakrypt_core::signatures::{
    format_verification_report, sign_file_detached, verify_embedded_sak_signature,
    verify_file_detached,
};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> std::io::Result<Self> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("sakrypt_p3_{}_{n}", std::process::id()));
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

fn make_deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state = u64::from(seed).wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1);
    for b in &mut out {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *b = (state >> 56) as u8;
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn two_machine_offline_share_include_and_exclude_self_with_signed_verification() {
    let machine_a_dir = TempDir::new().unwrap();
    let machine_b_dir = TempDir::new().unwrap();
    let machine_c_dir = TempDir::new().unwrap();
    let exchange_dir = TempDir::new().unwrap();

    // Machine A creates Alice; Machine B creates Bob; Machine C creates Eve (unauthorized).
    let mgr_a = IdentityManager::open(machine_a_dir.path()).unwrap();
    let alice = mgr_a
        .create_identity("Alice Sender", Some("Primary"), None)
        .unwrap();

    let mgr_b = IdentityManager::open(machine_b_dir.path()).unwrap();
    let bob = mgr_b.create_identity("Bob Receiver", None, None).unwrap();

    let mgr_c = IdentityManager::open(machine_c_dir.path()).unwrap();
    let eve = mgr_c.create_identity("Eve Intruder", None, None).unwrap();

    // Export Bob's .sakpub and Alice's .sakpub offline.
    let bob_pub_json = mgr_b
        .export_identity_sakpub(&bob.id)
        .unwrap()
        .to_sakpub_json()
        .unwrap();
    let alice_pub_json = mgr_a
        .export_identity_sakpub(&alice.id)
        .unwrap()
        .to_sakpub_json()
        .unwrap();

    // Machine A imports Bob -> must start strictly unverified.
    let bob_imported = mgr_a.import_contact(&bob_pub_json).unwrap();
    assert_eq!(bob_imported.contact.trust_state, "unverified");
    assert_eq!(bob_imported.contact.fingerprint, bob.fingerprint);

    let (bob_label, bob_bundle) = mgr_a
        .load_contact_public_bundle(&bob_imported.contact.id)
        .unwrap();

    let src_file = exchange_dir.path().join("quarterly_budget.bin");
    let src_bytes = make_deterministic_bytes(128 * 1024 + 37, 42);
    std::fs::write(&src_file, &src_bytes).unwrap();

    let alice_seeds = mgr_a.load_identity_seeds(&alice.id, None).unwrap();
    let alice_bundle = alice_seeds.public_bundle().unwrap();

    // 1) Exclude-self + signed by Alice -> Bob decrypts, Alice CANNOT, Eve CANNOT.
    let sak_exclude_self = exchange_dir.path().join("for_bob_only.sak");
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![src_file.clone()],
            output_path: sak_exclude_self.clone(),
            mode: "recipient".to_string(),
            self_identity: None,
            recipients: vec![(bob_label.clone(), bob_bundle.clone())],
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: Some((alice_seeds.clone(), alice.fingerprint.clone())),
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 1,
        },
        "job-1",
        &cancel,
        |_| {},
    )
    .unwrap();

    // Before Bob imports Alice, signature outcome must be ValidUnverified.
    let inspect_b = inspect_package(&sak_exclude_self, Some(&mgr_b)).unwrap();
    assert!(inspect_b.signed);
    assert_eq!(inspect_b.recipient_count, 1);
    assert_eq!(
        inspect_b.recipient_hints[0]
            .eligible_local_identity_id
            .as_deref(),
        Some(bob.id.as_str())
    );

    let out_b1 = machine_b_dir.path().join("out_unverified");
    let bob_seeds = mgr_b.load_identity_seeds(&bob.id, None).unwrap();
    let dec_unverified = decrypt_container(
        &DecryptContainerParams {
            package_path: sak_exclude_self.clone(),
            output_dir: out_b1.clone(),
            identity: Some(bob_seeds.clone()),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        Some(&mgr_b),
        "job-2",
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(
        dec_unverified.signature_outcome,
        SignatureOutcome::ValidUnverified
    );
    assert_eq!(
        std::fs::read(out_b1.join("quarterly_budget.bin")).unwrap(),
        src_bytes
    );

    // Alice excluded herself -> must fail with EKeyIneligible!
    let err_alice = decrypt_container(
        &DecryptContainerParams {
            package_path: sak_exclude_self.clone(),
            output_dir: machine_a_dir.path().join("fail"),
            identity: Some(alice_seeds.clone()),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        Some(&mgr_a),
        "job-3",
        &cancel,
        |_| {},
    )
    .unwrap_err();
    assert_eq!(err_alice.code, SakErrorCode::EKeyIneligible);

    // Eve is unrelated -> must fail with EKeyIneligible!
    let eve_seeds = mgr_c.load_identity_seeds(&eve.id, None).unwrap();
    let err_eve = decrypt_container(
        &DecryptContainerParams {
            package_path: sak_exclude_self.clone(),
            output_dir: machine_c_dir.path().join("fail"),
            identity: Some(eve_seeds),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        Some(&mgr_c),
        "job-4",
        &cancel,
        |_| {},
    )
    .unwrap_err();
    assert_eq!(err_eve.code, SakErrorCode::EKeyIneligible);

    // Now Bob imports AND verifies Alice's .sakpub -> outcome upgrades to ValidVerified!
    let alice_on_b = mgr_b.import_contact(&alice_pub_json).unwrap();
    mgr_b.verify_contact(&alice_on_b.contact.id).unwrap();

    let out_b2 = machine_b_dir.path().join("out_verified");
    let dec_verified = decrypt_container(
        &DecryptContainerParams {
            package_path: sak_exclude_self.clone(),
            output_dir: out_b2,
            identity: Some(bob_seeds),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        Some(&mgr_b),
        "job-5",
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(
        dec_verified.signature_outcome,
        SignatureOutcome::ValidVerified
    );

    // 2) Include-self -> Alice can also decrypt her own shared copy.
    let sak_include_self = exchange_dir.path().join("for_bob_and_self.sak");
    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![src_file],
            output_path: sak_include_self.clone(),
            mode: "recipient".to_string(),
            self_identity: Some(("Alice Sender".to_string(), alice_bundle)),
            recipients: vec![(bob_label, bob_bundle)],
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 1,
        },
        "job-6",
        &cancel,
        |_| {},
    )
    .unwrap();

    let out_a = machine_a_dir.path().join("self_copy");
    let dec_a = decrypt_container(
        &DecryptContainerParams {
            package_path: sak_include_self,
            output_dir: out_a.clone(),
            identity: Some(alice_seeds),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        Some(&mgr_a),
        "job-7",
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(dec_a.signature_outcome, SignatureOutcome::Unsigned);
    assert_eq!(
        std::fs::read(out_a.join("quarterly_budget.bin")).unwrap(),
        src_bytes
    );
}

#[test]
fn multi_recipient_five_slots_isolation() {
    let dir = TempDir::new().unwrap();
    let mgr = IdentityManager::open(dir.path()).unwrap();
    let mut seeds = Vec::new();
    let mut recipients = Vec::new();

    for i in 0..5 {
        let id = mgr
            .create_identity(&format!("Recipient {i}"), None, None)
            .unwrap();
        let s = mgr.load_identity_seeds(&id.id, None).unwrap();
        let b = s.public_bundle().unwrap();
        recipients.push((id.name.clone(), b));
        seeds.push(s);
    }
    let outsider_id = mgr.create_identity("Outsider", None, None).unwrap();
    let outsider_seeds = mgr.load_identity_seeds(&outsider_id.id, None).unwrap();

    let src = dir.path().join("team_note.txt");
    std::fs::write(&src, b"Top secret post-quantum memo").unwrap();
    let sak = dir.path().join("team.sak");
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![src],
            output_path: sak.clone(),
            mode: "recipient".to_string(),
            self_identity: None,
            recipients,
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 1,
        },
        "job-multi",
        &cancel,
        |_| {},
    )
    .unwrap();

    let inspection = inspect_package(&sak, Some(&mgr)).unwrap();
    assert_eq!(inspection.recipient_count, 5);

    for (idx, s) in seeds.into_iter().enumerate() {
        let out = dir.path().join(format!("dec_{idx}"));
        decrypt_container(
            &DecryptContainerParams {
                package_path: sak.clone(),
                output_dir: out.clone(),
                identity: Some(s),
                password: None,
                overwrite_policy: OverwritePolicy::Rename,
            },
            None,
            "job-multi-dec",
            &cancel,
            |_| {},
        )
        .unwrap();
        assert_eq!(
            std::fs::read(out.join("team_note.txt")).unwrap(),
            b"Top secret post-quantum memo"
        );
    }

    let err = decrypt_container(
        &DecryptContainerParams {
            package_path: sak,
            output_dir: dir.path().join("dec_outsider"),
            identity: Some(outsider_seeds),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        None,
        "job-multi-fail",
        &cancel,
        |_| {},
    )
    .unwrap_err();
    assert_eq!(err.code, SakErrorCode::EKeyIneligible);
}

#[test]
fn boundary_sizes_folder_hierarchy_and_collision_policies() {
    let dir = TempDir::new().unwrap();
    let mgr = IdentityManager::open(dir.path()).unwrap();
    let me = mgr.create_identity("Local Owner", None, None).unwrap();
    let seeds = mgr.load_identity_seeds(&me.id, None).unwrap();
    let bundle = seeds.public_bundle().unwrap();
    let cancel = Arc::new(AtomicBool::new(false));

    // Boundary sizes: 0 B, 1 B, and 1.5 MiB (crosses 1 MiB chunk boundary cleanly)
    let tree = dir.path().join("bundle_root");
    std::fs::create_dir_all(tree.join("empty_dir")).unwrap();
    std::fs::create_dir_all(tree.join("nested/deep")).unwrap();
    std::fs::write(tree.join("zero.bin"), b"").unwrap();
    std::fs::write(tree.join("one.bin"), [0x7Au8]).unwrap();
    let big_data = make_deterministic_bytes(1024 * 1024 + 512 * 1024 + 19, 99);
    std::fs::write(tree.join("nested/deep/chunked.bin"), &big_data).unwrap();

    let sak = dir.path().join("hierarchy.sak");
    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![tree.clone()],
            output_path: sak.clone(),
            mode: "personal".to_string(),
            self_identity: Some((me.name.clone(), bundle)),
            recipients: Vec::new(),
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 1,
        },
        "job-tree",
        &cancel,
        |_| {},
    )
    .unwrap();

    let out = dir.path().join("restored");
    let res1 = decrypt_container(
        &DecryptContainerParams {
            package_path: sak.clone(),
            output_dir: out.clone(),
            identity: Some(seeds.clone()),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        None,
        "job-tree-dec1",
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(res1.files_restored, 3);
    assert!(out.join("bundle_root/empty_dir").is_dir());
    assert_eq!(
        std::fs::read(out.join("bundle_root/zero.bin")).unwrap(),
        b""
    );
    assert_eq!(
        std::fs::read(out.join("bundle_root/one.bin")).unwrap(),
        [0x7Au8]
    );
    assert_eq!(
        std::fs::read(out.join("bundle_root/nested/deep/chunked.bin")).unwrap(),
        big_data
    );

    // Collision policy Rename -> produces `one (1).bin` without overwriting `one.bin`!
    std::fs::write(out.join("bundle_root/one.bin"), [0xFFu8]).unwrap();
    decrypt_container(
        &DecryptContainerParams {
            package_path: sak.clone(),
            output_dir: out.clone(),
            identity: Some(seeds.clone()),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        None,
        "job-tree-rename",
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(
        std::fs::read(out.join("bundle_root/one.bin")).unwrap(),
        [0xFFu8]
    );
    assert_eq!(
        std::fs::read(out.join("bundle_root/one (1).bin")).unwrap(),
        [0x7Au8]
    );

    // Collision policy Skip -> leaves existing `one.bin` untouched and does NOT create `one (2).bin`!
    decrypt_container(
        &DecryptContainerParams {
            package_path: sak,
            output_dir: out.clone(),
            identity: Some(seeds),
            password: None,
            overwrite_policy: OverwritePolicy::Skip,
        },
        None,
        "job-tree-skip",
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(!out.join("bundle_root/one (2).bin").exists());
}

#[test]
fn password_mode_and_wrong_passphrase_rejected() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("notes.txt");
    std::fs::write(&src, b"Argon2id passphrase protected payload").unwrap();

    let sak = dir.path().join("pw.sak");
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![src],
            output_path: sak.clone(),
            mode: "password".to_string(),
            self_identity: None,
            recipients: Vec::new(),
            password: Some(Zeroizing::new("CorrectHorseBatteryStaple!99".to_string())),
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 1,
        },
        "job-pw",
        &cancel,
        |_| {},
    )
    .unwrap();

    let err = decrypt_container(
        &DecryptContainerParams {
            package_path: sak.clone(),
            output_dir: dir.path().join("bad_pw"),
            identity: None,
            password: Some(Zeroizing::new("WrongPassphrase!".to_string())),
            overwrite_policy: OverwritePolicy::Rename,
        },
        None,
        "job-pw-bad",
        &cancel,
        |_| {},
    )
    .unwrap_err();
    assert_eq!(err.code, SakErrorCode::EAuthFailed);
    // Ensure failed password decrypt left zero plaintext outputs behind.
    assert!(
        !dir.path().join("bad_pw/notes.txt").exists(),
        "No plaintext should exist on authentication failure"
    );

    let out = dir.path().join("ok_pw");
    decrypt_container(
        &DecryptContainerParams {
            package_path: sak,
            output_dir: out.clone(),
            identity: None,
            password: Some(Zeroizing::new("CorrectHorseBatteryStaple!99".to_string())),
            overwrite_policy: OverwritePolicy::Rename,
        },
        None,
        "job-pw-ok",
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(
        std::fs::read(out.join("notes.txt")).unwrap(),
        b"Argon2id passphrase protected payload"
    );
}

#[test]
fn privacy_mode_scrubs_plaintext_names_and_applies_padding_bucket() {
    let dir = TempDir::new().unwrap();
    let mgr = IdentityManager::open(dir.path()).unwrap();
    let bob = mgr
        .create_identity("Bob_TopSecret_Name_771", None, None)
        .unwrap();
    let bob_seeds = mgr.load_identity_seeds(&bob.id, None).unwrap();
    let bob_bundle = bob_seeds.public_bundle().unwrap();

    let secret_folder = dir.path().join("Project_Blackstar_Folder_882");
    std::fs::create_dir_all(&secret_folder).unwrap();
    let secret_file = secret_folder.join("classified_salary_sheet_991.txt");
    std::fs::write(&secret_file, b"salary=123456").unwrap();

    let sak = dir.path().join("opaque_archive.sak");
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![secret_folder],
            output_path: sak.clone(),
            mode: "recipient".to_string(),
            self_identity: None,
            recipients: vec![("Bob_TopSecret_Name_771".to_string(), bob_bundle)],
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: true,
            padding_bucket: PrivacyPaddingBucket::Mb1,
            chunk_size_mib: 1,
        },
        "job-priv",
        &cancel,
        |_| {},
    )
    .unwrap();

    let meta_len = std::fs::metadata(&sak).unwrap().len();
    assert_eq!(
        meta_len % (1024 * 1024),
        0,
        "1 MiB padding bucket must align cleanly"
    );

    let raw_bytes = std::fs::read(&sak).unwrap();
    assert!(!contains_subslice(&raw_bytes, b"Bob_TopSecret_Name_771"));
    assert!(!contains_subslice(&raw_bytes, bob.fingerprint.as_bytes()));
    assert!(!contains_subslice(
        &raw_bytes,
        b"Project_Blackstar_Folder_882"
    ));
    assert!(!contains_subslice(
        &raw_bytes,
        b"classified_salary_sheet_991"
    ));
    assert!(!contains_subslice(&raw_bytes, b"salary=123456"));

    // Bob's Privacy Mode opaque hint MUST still resolve locally on Bob's machine!
    let inspect = inspect_package(&sak, Some(&mgr)).unwrap();
    assert!(inspect.privacy_mode);
    assert!(inspect.recipient_hints[0].opaque);
    assert_eq!(
        inspect.recipient_hints[0]
            .eligible_local_identity_id
            .as_deref(),
        Some(bob.id.as_str())
    );

    let out = dir.path().join("priv_out");
    decrypt_container(
        &DecryptContainerParams {
            package_path: sak,
            output_dir: out.clone(),
            identity: Some(bob_seeds),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        None,
        "job-priv-dec",
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(
        std::fs::read(out.join("Project_Blackstar_Folder_882/classified_salary_sheet_991.txt"))
            .unwrap(),
        b"salary=123456"
    );
}

#[test]
fn detached_and_embedded_signatures_and_tamper_resistance() {
    let signer_dir = TempDir::new().unwrap();
    let verifier_dir = TempDir::new().unwrap();
    let work_dir = TempDir::new().unwrap();

    let signer_mgr = IdentityManager::open(signer_dir.path()).unwrap();
    let signer = signer_mgr
        .create_identity("Release Signer", None, None)
        .unwrap();
    let signer_seeds = signer_mgr.load_identity_seeds(&signer.id, None).unwrap();
    let signer_pub = signer_mgr
        .export_identity_sakpub(&signer.id)
        .unwrap()
        .to_sakpub_json()
        .unwrap();

    let verifier_mgr = IdentityManager::open(verifier_dir.path()).unwrap();

    let artifact = work_dir.path().join("firmware.bin");
    let sig_file = work_dir.path().join("firmware.bin.saksig");
    std::fs::write(&artifact, make_deterministic_bytes(64 * 1024, 7)).unwrap();

    sign_file_detached(&artifact, &sig_file, &signer_seeds, &signer.fingerprint).unwrap();

    // 1. Unknown signer -> ValidUnverified
    let v1 = verify_file_detached(&artifact, &sig_file, None, Some(&verifier_mgr)).unwrap();
    assert_eq!(v1.outcome, SignatureOutcome::ValidUnverified);

    // 2. Imported unverified contact -> still ValidUnverified (with resolved contact name)
    let imported = verifier_mgr.import_contact(&signer_pub).unwrap();
    let v2 = verify_file_detached(&artifact, &sig_file, None, Some(&verifier_mgr)).unwrap();
    assert_eq!(v2.outcome, SignatureOutcome::ValidUnverified);
    assert_eq!(v2.signer_name.as_deref(), Some("Release Signer"));

    // 3. Verified contact -> ValidVerified
    verifier_mgr.verify_contact(&imported.contact.id).unwrap();
    let v3 = verify_file_detached(&artifact, &sig_file, None, Some(&verifier_mgr)).unwrap();
    assert_eq!(v3.outcome, SignatureOutcome::ValidVerified);

    let report = format_verification_report("firmware.bin", &v3);
    assert!(report.contains("VALID — SIGNER VERIFIED"));
    assert!(report.contains(&signer.fingerprint));

    // 4. Tamper target file -> Invalid
    let tampered = work_dir.path().join("firmware_tampered.bin");
    let mut bad_bytes = std::fs::read(&artifact).unwrap();
    bad_bytes[100] ^= 0x01;
    std::fs::write(&tampered, &bad_bytes).unwrap();
    let v4 = verify_file_detached(&tampered, &sig_file, None, Some(&verifier_mgr)).unwrap();
    assert_eq!(v4.outcome, SignatureOutcome::Invalid);

    // 5. Embedded .sak container signature tamper & format downgrade checks
    let bundle = signer_seeds.public_bundle().unwrap();
    let sak = work_dir.path().join("signed.sak");
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![artifact.clone()],
            output_path: sak.clone(),
            mode: "personal".to_string(),
            self_identity: Some((signer.name.clone(), bundle)),
            recipients: Vec::new(),
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: Some((signer_seeds.clone(), signer.fingerprint.clone())),
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 1,
        },
        "job-sig",
        &cancel,
        |_| {},
    )
    .unwrap();

    let emb_ok = verify_embedded_sak_signature(&sak, None, Some(&verifier_mgr)).unwrap();
    assert_eq!(emb_ok.outcome, SignatureOutcome::ValidVerified);

    // Flip 1 byte in payload section -> verify_embedded_sak_signature MUST detect Invalid!
    let parsed = parse_container_file(&sak).unwrap();
    let tam_sak = work_dir.path().join("signed_tampered.sak");
    std::fs::copy(&sak, &tam_sak).unwrap();
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&tam_sak)
            .unwrap();
        f.seek(SeekFrom::Start(parsed.payload_range.0 + 32))
            .unwrap();
        let mut byte = [0u8; 1];
        f.read_exact(&mut byte).unwrap();
        byte[0] ^= 0x80;
        f.seek(SeekFrom::Start(parsed.payload_range.0 + 32))
            .unwrap();
        f.write_all(&byte).unwrap();
    }
    let emb_bad = verify_embedded_sak_signature(&tam_sak, None, Some(&verifier_mgr)).unwrap();
    assert_eq!(emb_bad.outcome, SignatureOutcome::Invalid);

    // Decrypting tampered .sak must also fail cleanly without exposing files!
    let dec_err = decrypt_container(
        &DecryptContainerParams {
            package_path: tam_sak,
            output_dir: work_dir.path().join("tam_out"),
            identity: Some(signer_seeds),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        Some(&verifier_mgr),
        "job-tam-dec",
        &cancel,
        |_| {},
    )
    .unwrap_err();
    assert_eq!(dec_err.code, SakErrorCode::EAuthFailed);

    // Downgrade profile tag from PQ1 to PQ0 -> EProfileUnsupported, version 1 -> 2 -> EFormatVersion!
    let downgrade_sak = work_dir.path().join("downgrade.sak");
    std::fs::copy(&sak, &downgrade_sak).unwrap();
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&downgrade_sak)
            .unwrap();
        // Profile starts at offset 9 (`7B MAGIC + 2B VERSION`)
        f.seek(SeekFrom::Start(9)).unwrap();
        f.write_all(b"PQ0\0").unwrap();
    }
    let downgrade_err = parse_container_file(&downgrade_sak).unwrap_err();
    assert_eq!(downgrade_err.code, SakErrorCode::EProfileUnsupported);

    let future_ver_sak = work_dir.path().join("future_ver.sak");
    std::fs::copy(&sak, &future_ver_sak).unwrap();
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&future_ver_sak)
            .unwrap();
        f.seek(SeekFrom::Start(7)).unwrap();
        f.write_all(&2u16.to_be_bytes()).unwrap();
    }
    let ver_err = parse_container_file(&future_ver_sak).unwrap_err();
    assert_eq!(ver_err.code, SakErrorCode::EFormatVersion);

    // Truncated container -> rejected cleanly with no panic
    let trunc_sak = work_dir.path().join("truncated.sak");
    let full = std::fs::read(&sak).unwrap();
    std::fs::write(&trunc_sak, &full[..full.len() / 2]).unwrap();
    assert!(parse_container_file(&trunc_sak).is_err());
}
