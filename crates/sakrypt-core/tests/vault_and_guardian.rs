#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Phase 6 integration tests: `.sakvault` encrypted vault lifecycle, integrity verification,
//! tamper rejection, locked-state plaintext leak scan, and Key Guardian `.sakkey` backup &
//! fresh-machine + trusted-recovery-recipient restore.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use sakrypt_core::SakErrorCode;
use sakrypt_core::container::{
    DecryptContainerParams, EncryptContainerParams, OverwritePolicy, PrivacyPaddingBucket,
    decrypt_container, encrypt_to_container,
};
use sakrypt_core::guardian::{
    export_sakkey_backup, preview_sakkey_backup, restore_identity_from_sakkey,
};
use sakrypt_core::identity::IdentityManager;
use sakrypt_core::kdf::ArgonPreset;
use sakrypt_core::vault::{
    add_files_to_vault, create_vault, extract_vault_item, list_vault_items, list_vaults,
    register_existing_vault, remove_vault_item, unlock_vault, verify_vault_integrity,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> std::io::Result<Self> {
        let dir = std::env::temp_dir().join(format!("sakrypt_p6_{}_{}", tag, std::process::id()));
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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn sakvault_lifecycle_integrity_and_locked_leak_scan() {
    let dir = TempDir::new("vault").unwrap();
    let mgr = IdentityManager::open(dir.path()).unwrap();

    let vault_path = dir.path().join("finances.sakvault");
    let created = create_vault(
        mgr.db(),
        "Personal Finances",
        &vault_path,
        "VaultPassphrase!PQ1",
        ArgonPreset::Fast,
    )
    .unwrap();
    assert!(created.locked);
    assert_eq!(created.item_count, 0);

    // Wrong passphrase must fail
    let bad_unlock = unlock_vault(mgr.db(), &created.id, "WrongPassword!").unwrap_err();
    assert_eq!(bad_unlock.code, SakErrorCode::EAuthFailed);

    // Unlock cleanly
    let (cek, empty_items) = unlock_vault(mgr.db(), &created.id, "VaultPassphrase!PQ1").unwrap();
    assert!(empty_items.is_empty());

    // Create distinctive sensitive payloads outside data dir, then delete originals after adding to vault!
    let src_dir = TempDir::new("vault_src").unwrap();
    let file_a = src_dir.path().join("VAULT_SECRET_FILENAME_XYZ.txt");
    let file_b = src_dir.path().join("tax_return_2026.pdf");
    std::fs::write(&file_a, b"TOP_SECRET_BANK_ACCOUNT_99887766").unwrap();
    std::fs::write(&file_b, vec![0x42u8; 200_000]).unwrap();

    let items_after_add =
        add_files_to_vault(mgr.db(), &created.id, &cek, &[file_a, file_b]).unwrap();
    assert_eq!(items_after_add.len(), 2);

    // Drop CEK (simulating lock), drop manager flush, then scan ALL files in data_dir for leaked plaintext!
    let mut unlocked = HashSet::new();
    let summaries = list_vaults(mgr.db(), &unlocked).unwrap();
    assert!(summaries[0].locked);
    assert_eq!(summaries[0].item_count, 2);

    let vault_bytes = std::fs::read(&vault_path).unwrap();
    assert!(!contains_subslice(
        &vault_bytes,
        b"VAULT_SECRET_FILENAME_XYZ"
    ));
    assert!(!contains_subslice(&vault_bytes, b"tax_return_2026"));
    assert!(!contains_subslice(
        &vault_bytes,
        b"TOP_SECRET_BANK_ACCOUNT_99887766"
    ));

    let db_bytes = std::fs::read(dir.path().join("sakrypt.db")).unwrap();
    assert!(!contains_subslice(&db_bytes, b"VAULT_SECRET_FILENAME_XYZ"));
    assert!(!contains_subslice(
        &db_bytes,
        b"TOP_SECRET_BANK_ACCOUNT_99887766"
    ));

    // Unlock again, extract item A and verify byte-exact restoration + integrity verification!
    let (cek2, listed) = unlock_vault(mgr.db(), &created.id, "VaultPassphrase!PQ1").unwrap();
    unlocked.insert(created.id.clone());
    assert_eq!(listed.len(), 2);
    assert_eq!(
        list_vault_items(mgr.db(), &created.id, &cek2)
            .unwrap()
            .len(),
        2
    );

    let report = verify_vault_integrity(mgr.db(), &created.id, &cek2).unwrap();
    assert_eq!(report.verified_items, 2);
    assert_eq!(report.verified_bytes, 32 + 200_000);

    let extracted_a = dir.path().join("extracted_secret.txt");
    let item_a = listed
        .iter()
        .find(|i| i.relative_path == "VAULT_SECRET_FILENAME_XYZ.txt")
        .unwrap();
    extract_vault_item(mgr.db(), &created.id, &cek2, &item_a.id, &extracted_a).unwrap();
    assert_eq!(
        std::fs::read(&extracted_a).unwrap(),
        b"TOP_SECRET_BANK_ACCOUNT_99887766"
    );

    // Remove item A and confirm only item B remains
    let after_rm = remove_vault_item(mgr.db(), &created.id, &cek2, &item_a.id).unwrap();
    assert_eq!(after_rm.len(), 1);
    assert_eq!(after_rm[0].relative_path, "tax_return_2026.pdf");

    // Flip 1 byte in tail of .sakvault -> verify_vault_integrity MUST fail with EAuthFailed!
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&vault_path)
            .unwrap();
        let len = f.metadata().unwrap().len();
        f.seek(SeekFrom::Start(len - 32)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0xFF;
        f.seek(SeekFrom::Start(len - 32)).unwrap();
        f.write_all(&b).unwrap();
    }
    let tam_err = verify_vault_integrity(mgr.db(), &created.id, &cek2).unwrap_err();
    assert_eq!(tam_err.code, SakErrorCode::EAuthFailed);

    // Register existing vault cleanly in fresh DB profile
    let dir2 = TempDir::new("vault_reimport").unwrap();
    let mgr2 = IdentityManager::open(dir2.path()).unwrap();
    let reg = register_existing_vault(mgr2.db(), Some("Recovered Vault"), &vault_path).unwrap();
    assert_eq!(reg.name, "Recovered Vault");
}

#[test]
fn key_guardian_sakkey_backup_and_fresh_machine_recovery() {
    let machine_a = TempDir::new("kg_a").unwrap();
    let machine_b = TempDir::new("kg_b_fresh").unwrap();
    let machine_rec = TempDir::new("kg_trusted_friend").unwrap();
    let work = TempDir::new("kg_work").unwrap();

    let mgr_a = IdentityManager::open(machine_a.path()).unwrap();
    let alice = mgr_a
        .create_identity("Alice Guardian", Some("Primary"), Some("dpapi-extra-pw"))
        .unwrap();
    assert!(alice.backup_stale);

    let mgr_rec = IdentityManager::open(machine_rec.path()).unwrap();
    let bob = mgr_rec.create_identity("Bob Trusted", None, None).unwrap();
    let bob_pub = mgr_rec
        .export_identity_sakpub(&bob.id)
        .unwrap()
        .to_sakpub_json()
        .unwrap();
    let bob_on_a = mgr_a.import_contact(&bob_pub).unwrap();
    mgr_a.verify_contact(&bob_on_a.contact.id).unwrap();

    // Alice exports a .sakkey backup + recovery kit with BOTH passphrase and Bob as trusted recovery recipient
    let sakkey_path = work.path().join("alice_backup.sakkey");
    let export_out = export_sakkey_backup(
        &mgr_a,
        &alice.id,
        Some("dpapi-extra-pw"),
        "BackupMasterPassphrase!2026",
        ArgonPreset::Fast,
        Some(&bob_on_a.contact.id),
        &sakkey_path,
    )
    .unwrap();
    assert!(export_out.printable_kit_text.contains(&alice.fingerprint));
    assert!(export_out.printable_kit_text.contains(&bob.fingerprint));

    // Backup staleness must now be cleared on Machine A!
    let updated_alice = mgr_a
        .list_identities(false)
        .unwrap()
        .into_iter()
        .find(|i| i.id == alice.id)
        .unwrap();
    assert!(!updated_alice.backup_stale);
    assert!(updated_alice.last_backup_at.is_some());

    // Alice encrypts a .sak file before Machine A "dies"
    let secret_doc = work.path().join("will.txt");
    std::fs::write(&secret_doc, b"Restored identically on a fresh Windows PC").unwrap();
    let alice_seeds = mgr_a
        .load_identity_seeds(&alice.id, Some("dpapi-extra-pw"))
        .unwrap();
    let alice_bundle = alice_seeds.public_bundle().unwrap();
    let sak_file = work.path().join("will.sak");
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![secret_doc],
            output_path: sak_file.clone(),
            mode: "personal".to_string(),
            self_identity: Some((alice.name.clone(), alice_bundle)),
            recipients: Vec::new(),
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 1,
        },
        "kg-test",
        &cancel,
        |_| {},
    )
    .unwrap();

    // Machine B (fresh profile, zero prior data): wrong backup passphrase fails, right one restores exact identity!
    let mgr_b = IdentityManager::open(machine_b.path()).unwrap();
    let preview_b = preview_sakkey_backup(&mgr_b, &sakkey_path).unwrap();
    assert_eq!(preview_b.identity_fingerprint, alice.fingerprint);
    assert!(preview_b.has_recovery_recipient);
    assert_eq!(preview_b.matching_local_recovery_id, None);

    let err_bad = restore_identity_from_sakkey(
        &mgr_b,
        &sakkey_path,
        Some("WrongBackupPassword"),
        None,
        None,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(err_bad.code, SakErrorCode::EAuthFailed);

    let restored_b = restore_identity_from_sakkey(
        &mgr_b,
        &sakkey_path,
        Some("BackupMasterPassphrase!2026"),
        None,
        None,
        Some("new-local-pass"),
        None,
    )
    .unwrap();
    assert_eq!(restored_b.fingerprint, alice.fingerprint);

    let restored_seeds_b = mgr_b
        .load_identity_seeds(&restored_b.id, Some("new-local-pass"))
        .unwrap();
    let out_b = work.path().join("restored_dec");
    decrypt_container(
        &DecryptContainerParams {
            package_path: sak_file.clone(),
            output_dir: out_b.clone(),
            identity: Some(restored_seeds_b),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        Some(&mgr_b),
        "kg-dec",
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(
        std::fs::read(out_b.join("will.txt")).unwrap(),
        b"Restored identically on a fresh Windows PC"
    );

    // Trusted recovery recipient Bob restores Alice WITHOUT Alice's backup passphrase!
    let preview_rec = preview_sakkey_backup(&mgr_rec, &sakkey_path).unwrap();
    assert_eq!(
        preview_rec.matching_local_recovery_id.as_deref(),
        Some(bob.id.as_str())
    );

    let restored_via_bob = restore_identity_from_sakkey(
        &mgr_rec,
        &sakkey_path,
        None,
        Some(&bob.id),
        None,
        None,
        Some("Alice (Recovered via Bob)"),
    )
    .unwrap();
    assert_eq!(restored_via_bob.fingerprint, alice.fingerprint);
}
