//! Phase 2 integration tests: DPAPI keystore, SQLite metadata isolation, .sakpub round-trip across two profiles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use sakrypt_core::SakErrorCode;
use sakrypt_core::identity::IdentityManager;
use sakrypt_core::sakpub::SakPubEnvelope;

fn fresh_temp_profile(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sakrypt_p2_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn dpapi_keystore_and_two_profile_sakpub_roundtrip() {
    let dir_a = fresh_temp_profile("machine_a");
    let dir_b = fresh_temp_profile("machine_b");

    let mgr_a = IdentityManager::open(&dir_a).unwrap();
    let mgr_b = IdentityManager::open(&dir_b).unwrap();

    // 1. Machine A creates a passphrase-hardened SAK ID and exports .sakpub + compact QR payload
    let id_a = mgr_a
        .create_identity(
            "Alice Work",
            Some("Hardware workstation"),
            Some("strong-pass-42"),
        )
        .unwrap();
    assert!(id_a.has_passphrase_layer);
    assert!(id_a.backup_stale);

    // Wrong or missing passphrase fails cleanly; correct passphrase unseals DPAPI + Argon2id
    assert_eq!(
        mgr_a.load_identity_seeds(&id_a.id, None).unwrap_err().code,
        SakErrorCode::EAuthFailed
    );
    assert_eq!(
        mgr_a
            .load_identity_seeds(&id_a.id, Some("wrong"))
            .unwrap_err()
            .code,
        SakErrorCode::EAuthFailed
    );
    let seeds_a = mgr_a
        .load_identity_seeds(&id_a.id, Some("strong-pass-42"))
        .unwrap();
    assert_eq!(
        seeds_a.public_bundle().unwrap().fingerprint_hex().unwrap(),
        id_a.fingerprint
    );

    // Verify SQLite never stores raw secret seed bytes
    let db_bytes = std::fs::read(dir_a.join("sakrypt.db")).unwrap();
    assert!(!db_bytes.windows(32).any(|w| w == seeds_a.dsa_seed));

    // Export .sakpub JSON & compact QR bundle
    let pub_a = mgr_a.export_identity_sakpub(&id_a.id).unwrap();
    let sakpub_json = pub_a.to_sakpub_json().unwrap();
    let qr_payload = pub_a.to_compact_qr_payload().unwrap();
    assert!(qr_payload.starts_with("SAKPUBZ1:"));

    // 2. Machine B imports Machine A's .sakpub — must start strictly unverified
    let out1 = mgr_b.import_contact(&sakpub_json).unwrap();
    assert!(!out1.duplicate_matched);
    assert!(!out1.name_suffixed);
    assert_eq!(out1.contact.trust_state, "unverified");
    assert_eq!(out1.contact.fingerprint, id_a.fingerprint);

    // Importing again via QR payload matches existing fingerprint
    let out2 = mgr_b.import_contact(&qr_payload).unwrap();
    assert!(out2.duplicate_matched);
    assert_eq!(out2.contact.id, out1.contact.id);

    // Importing a DIFFERENT identity with the same display name suffixes "Alice Work (2)"
    let id_a2 = mgr_a.create_identity("Alice Work", None, None).unwrap();
    let pub_a2 = mgr_a.export_identity_sakpub(&id_a2.id).unwrap();
    let out3 = mgr_b
        .import_contact(&pub_a2.to_compact_qr_payload().unwrap())
        .unwrap();
    assert!(!out3.duplicate_matched);
    assert!(out3.name_suffixed);
    assert_eq!(out3.contact.name, "Alice Work (2)");

    // Tampered fingerprint in .sakpub is rejected
    let mut forged: SakPubEnvelope = serde_json::from_str(&sakpub_json).unwrap();
    forged.fingerprint = "0".repeat(64);
    let forged_str = serde_json::to_string(&forged).unwrap();
    assert_eq!(
        mgr_b.import_contact(&forged_str).unwrap_err().code,
        SakErrorCode::EAuthFailed
    );

    // Corrupt bundle is rejected
    assert_eq!(
        mgr_b.import_contact("not valid json").unwrap_err().code,
        SakErrorCode::EInvalidInput
    );

    // Explicit verification transitions contact to verified
    let verified = mgr_b.verify_contact(&out1.contact.id).unwrap();
    assert_eq!(verified.trust_state, "verified");
    assert!(verified.verified_at.is_some());

    // Rename, archive, delete protection (requires exact typed name)
    let renamed = mgr_a.rename_identity(&id_a2.id, "Alice Archive").unwrap();
    assert_eq!(renamed.name, "Alice Archive");
    let archived = mgr_a.set_identity_archived(&id_a2.id, true).unwrap();
    assert!(archived.archived);
    assert_eq!(mgr_a.list_identities(false).unwrap().len(), 1);
    assert_eq!(mgr_a.list_identities(true).unwrap().len(), 2);

    assert_eq!(
        mgr_a
            .delete_identity(&id_a2.id, "wrong name")
            .unwrap_err()
            .code,
        SakErrorCode::EInvalidInput
    );
    mgr_a.delete_identity(&id_a2.id, "Alice Archive").unwrap();
    assert_eq!(mgr_a.list_identities(true).unwrap().len(), 1);
    assert!(!dir_a.join(format!("keys/{}.dpapi", id_a2.id)).exists());

    drop(mgr_a);
    drop(mgr_b);
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}
