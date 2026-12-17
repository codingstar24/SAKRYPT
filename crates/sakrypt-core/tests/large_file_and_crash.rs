#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Phase 4 robustness, large-file, crash recovery, and parser fuzzing tests (§5 P4/P12, §25).

use std::fs::{File, OpenOptions};
use std::io::{Cursor, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sakrypt_core::container::{
    DecryptContainerParams, EncryptContainerParams, OverwritePolicy, PrivacyPaddingBucket,
    decrypt_container, encrypt_to_container, parse_container_reader, sweep_decrypt_staging_dirs,
};
use sakrypt_core::kdf::ArgonPreset;
use sakrypt_core::pqc::IdentitySecretSeeds;
use sakrypt_core::{SakErrorCode, current_process_memory_bytes, sweep_stale_temp_files};

struct WorkspaceTmpDir(PathBuf);

impl WorkspaceTmpDir {
    fn new(tag: &str) -> std::io::Result<Self> {
        let root = std::env::temp_dir()
            .join("sakrypt_tmp_phase4")
            .join(format!("{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root)?;
        Ok(Self(root))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkspaceTmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_sparse_file(path: &Path, len_bytes: u64) {
    {
        let f = File::create(path).unwrap();
        drop(f);
    }
    let _ = Command::new("fsutil")
        .args(["sparse", "setflag", &path.display().to_string()])
        .output();
    let f = OpenOptions::new().write(true).open(path).unwrap();
    f.set_len(len_bytes).unwrap();
}

#[test]
fn subprocess_kill_midstream_leaves_no_valid_container_and_sweeps_cleanly() {
    let tmp = WorkspaceTmpDir::new("crash_kill").unwrap();
    let src = tmp.path().join("big_input.bin");
    // 2 GiB sparse zero file takes several seconds to encrypt so kill deterministically hits mid-stream!
    create_sparse_file(&src, 2 * 1024 * 1024 * 1024);

    let out_sak = tmp.path().join("output.sak");
    let out_tmp = tmp.path().join("output.sak.tmp");

    let cli_exe = PathBuf::from(env!("CARGO_BIN_EXE_sakrypt-cli"));
    let mut child = Command::new(cli_exe)
        .args([
            "encrypt-pw",
            &src.display().to_string(),
            &out_sak.display().to_string(),
            "crash-test-pw",
            "4",
        ])
        .spawn()
        .unwrap();

    // Poll until .sak.tmp grows >= 32 MiB (~1.5%..25% written), then hard-kill!
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut saw_tmp = false;
    while Instant::now() < deadline {
        if let Ok(meta) = std::fs::metadata(&out_tmp)
            && meta.len() >= 32 * 1024 * 1024
        {
            saw_tmp = true;
            break;
        }
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let _ = child.kill();
    let _ = child.wait();

    assert!(
        saw_tmp,
        "Expected .sak.tmp staging file during mid-stream encryption"
    );
    assert!(
        !out_sak.exists(),
        "Killed encryption must never publish output.sak"
    );
    assert!(
        out_tmp.exists(),
        "Leftover .sak.tmp must exist immediately after SIGKILL"
    );
    let swept = sweep_stale_temp_files(tmp.path()).unwrap();
    assert!(swept >= 1);
    assert!(!out_tmp.exists());
}

#[test]
fn cooperative_cancel_midstream_leaves_zero_partial_outputs() {
    let tmp = WorkspaceTmpDir::new("cancel_mid").unwrap();
    let src = tmp.path().join("payload_cancel.bin");
    // 1.5 GiB sparse input ensures multiple 100 ms progress ticks fire during both encrypt & decrypt!
    create_sparse_file(&src, 1536 * 1024 * 1024);

    let (seeds, bundle) = IdentitySecretSeeds::generate_new().unwrap();
    let sak = tmp.path().join("aborted.sak");
    let cancel_enc = Arc::new(AtomicBool::new(false));
    let cancel_enc_cb = Arc::clone(&cancel_enc);
    let err_enc = encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![src.clone()],
            output_path: sak.clone(),
            mode: "personal".to_string(),
            self_identity: Some(("Tester".to_string(), bundle.clone())),
            recipients: Vec::new(),
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 4,
        },
        "cancel-enc",
        &cancel_enc,
        move |prog| {
            if prog.phase == "encrypting" && prog.bytes_done > 0 {
                cancel_enc_cb.store(true, Ordering::SeqCst);
            }
        },
    )
    .unwrap_err();
    assert_eq!(err_enc.code, SakErrorCode::ECancelled);
    assert!(!sak.exists());
    assert!(!tmp.path().join("aborted.sak.tmp").exists());

    // Now create a full 1.5 GiB .sak and cancel decrypt mid-stream -> zero plaintext allowed in out_dir!
    let full_sak = tmp.path().join("full.sak");
    let no_cancel = Arc::new(AtomicBool::new(false));
    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![src.clone()],
            output_path: full_sak.clone(),
            mode: "personal".to_string(),
            self_identity: Some(("Tester".to_string(), bundle)),
            recipients: Vec::new(),
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 4,
        },
        "full-enc",
        &no_cancel,
        |_| {},
    )
    .unwrap();
    let _ = std::fs::remove_file(&src);

    let dec_out = tmp.path().join("dec_out");
    let cancel_dec = Arc::new(AtomicBool::new(false));
    let cancel_dec_cb = Arc::clone(&cancel_dec);
    let err_dec = decrypt_container(
        &DecryptContainerParams {
            package_path: full_sak,
            output_dir: dec_out.clone(),
            identity: Some(seeds),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        None,
        "cancel-dec",
        &cancel_dec,
        move |prog| {
            if prog.phase == "decrypting" && prog.bytes_done > 0 {
                cancel_dec_cb.store(true, Ordering::SeqCst);
            }
        },
    )
    .unwrap_err();
    assert_eq!(err_dec.code, SakErrorCode::ECancelled);
    assert!(!dec_out.join("payload_cancel.bin").exists());
    assert_eq!(sweep_decrypt_staging_dirs(&dec_out), 0);

    // Simulated leftover staging directory from hard crash
    let leaked_staging = dec_out.join(".sakrypt-decrypt-crash99.tmp");
    std::fs::create_dir_all(&leaked_staging).unwrap();
    std::fs::write(leaked_staging.join("secret.txt"), b"partial plaintext").unwrap();
    assert_eq!(sweep_decrypt_staging_dirs(&dec_out), 1);
    assert!(!leaked_staging.exists());
}

#[test]
fn parser_fuzz_campaign_five_thousand_mutations_zero_panics() {
    let valid_sample_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/test-vectors/sak-v1/recipient_1.sak");
    let seed_bytes = if valid_sample_path.is_file() {
        std::fs::read(valid_sample_path).unwrap()
    } else {
        b"SAKRYPT\x00\x01PQ1\0".to_vec()
    };

    let mut rng_state = 0x5A17_9921_CAFE_BEEFu64;
    let mut next_u64 = || -> u64 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };

    for iter in 0..5_000usize {
        let mut mutated = seed_bytes.clone();
        match iter % 6 {
            0 => {
                // Random truncation
                let keep = (next_u64() as usize) % (mutated.len().max(1));
                mutated.truncate(keep);
            }
            1 => {
                // Single-byte & multi-byte bitflips in headers/section table
                let pos = (next_u64() as usize) % mutated.len().max(1);
                mutated[pos] ^= (next_u64() as u8) | 1;
            }
            2 => {
                // Adversarial section_count / integer overflow values in outer header
                if mutated.len() >= 48 {
                    let evil_cnt = match iter % 3 {
                        0 => u32::MAX,
                        1 => 1024 * 1024,
                        _ => 0,
                    };
                    mutated[16..20].copy_from_slice(&evil_cnt.to_be_bytes());
                }
            }
            3 => {
                // Hostile offsets / u64::MAX lengths in section table
                if mutated.len() >= 48 + 20 {
                    mutated[48 + 4..48 + 12].copy_from_slice(&u64::MAX.to_be_bytes());
                    mutated[48 + 12..48 + 20].copy_from_slice(&(u64::MAX - 5).to_be_bytes());
                }
            }
            4 => {
                // Pure random junk
                let len = (next_u64() as usize) % 512;
                mutated = (0..len).map(|_| next_u64() as u8).collect();
            }
            _ => {
                // Flip magic/version/flags + extend with junk
                if mutated.len() >= 16 {
                    let idx = (next_u64() as usize) % 16;
                    mutated[idx] = next_u64() as u8;
                }
                mutated.extend_from_slice(&[0xFFu8; 32]);
            }
        }

        let len = mutated.len() as u64;
        let mut cursor = Cursor::new(mutated);
        let _ = parse_container_reader(&mut cursor, len);
    }
}

#[test]
fn ten_gb_sparse_file_streams_under_96_mib_rss_ceiling() {
    let tmp = WorkspaceTmpDir::new("sparse_10gb").unwrap();
    let sparse_src = tmp.path().join("sparse_10gb.bin");
    let sak_out = tmp.path().join("sparse_10gb.sak");
    create_sparse_file(&sparse_src, 10 * 1024 * 1024 * 1024);

    let (_seeds, bundle) = IdentitySecretSeeds::generate_new().unwrap();
    let (rss_before, _) = current_process_memory_bytes();
    let cancel = Arc::new(AtomicBool::new(false));
    let mut progress_calls = 0usize;

    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![sparse_src.clone()],
            output_path: sak_out.clone(),
            mode: "personal".to_string(),
            self_identity: Some(("StreamCheck".to_string(), bundle)),
            recipients: Vec::new(),
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 4,
        },
        "10gb-check",
        &cancel,
        |_| {
            progress_calls += 1;
        },
    )
    .unwrap();

    let (_, rss_peak) = current_process_memory_bytes();
    let rss_delta_bytes = rss_peak.saturating_sub(rss_before);
    let max_allowed_delta = 96 * 1024 * 1024u64;
    assert!(
        rss_delta_bytes <= max_allowed_delta,
        "Peak RSS delta exceeded 96 MiB ceiling: {} bytes ({:.2} MiB)",
        rss_delta_bytes,
        rss_delta_bytes as f64 / (1024.0 * 1024.0)
    );
    assert!(progress_calls >= 2);
    assert!(std::fs::metadata(&sak_out).unwrap().len() >= 10 * 1024 * 1024 * 1024);

    // Explicitly remove 10 GiB .sak immediately as well as via RAII Drop
    let _ = std::fs::remove_file(&sak_out);
    let _ = std::fs::remove_file(&sparse_src);
    // Verify Cursor seekability baseline unused import check
    let mut c = Cursor::new(Vec::<u8>::new());
    let _ = c.seek(SeekFrom::Start(0));
}
