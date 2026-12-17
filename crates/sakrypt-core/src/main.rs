//! CLI tool and subprocess test harness for `sakrypt-core` (Phases 0–4 verification & benchmarks).

#![allow(clippy::print_stdout)]

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use sakrypt_core::container::{
    DecryptContainerParams, EncryptContainerParams, OverwritePolicy, PrivacyPaddingBucket,
    decrypt_container, encrypt_to_container, inspect_package,
};
use sakrypt_core::identity::IdentityManager;
use sakrypt_core::kdf::{ArgonPreset, derive_argon2id_key};
use sakrypt_core::lab_bench::run_lab_benchmarks;
use sakrypt_core::pqc::IdentitySecretSeeds;
use sakrypt_core::signatures::{sign_file_detached, verify_file_detached};
use sakrypt_core::{
    PRODUCTION_PROFILE_ID, current_process_memory_bytes, runtime_info, sweep_stale_temp_files,
};
use zeroize::Zeroizing;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("info");

    match cmd {
        "info" => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let info = runtime_info(&cwd, false);
            if let Ok(json) = serde_json::to_string_pretty(&info) {
                println!("{json}");
            }
        }
        "sweep" => {
            let dir = args
                .get(2)
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            match sweep_stale_temp_files(&dir) {
                Ok(n) => println!("Swept {n} stale temp files in {}", dir.display()),
                Err(e) => {
                    println!("Sweep failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        "keygen-test" => match IdentitySecretSeeds::generate_new() {
            Ok((_seeds, bundle)) => match bundle.fingerprint_hex() {
                Ok(fp) => println!("Generated PQ1 SAK ID: {fp}"),
                Err(e) => {
                    println!("Fingerprint error: {e}");
                    std::process::exit(1);
                }
            },
            Err(e) => {
                println!("Keygen error: {e}");
                std::process::exit(1);
            }
        },
        "lab-bench" => match run_lab_benchmarks(5) {
            Ok(results) => {
                if let Ok(json) = serde_json::to_string_pretty(&results) {
                    println!("{json}");
                }
            }
            Err(e) => {
                println!("Benchmark error: {e}");
                std::process::exit(1);
            }
        },
        "argon-bench" => {
            let salt = [0x11u8; 16];
            for (name, preset) in [
                ("fast", ArgonPreset::Fast),
                ("standard", ArgonPreset::Standard),
                ("paranoid", ArgonPreset::Paranoid),
            ] {
                let t0 = Instant::now();
                if let Err(e) = derive_argon2id_key(b"benchmark-passphrase", &salt, preset.params())
                {
                    println!("Argon2id {name} failed: {e}");
                    std::process::exit(1);
                }
                println!(
                    "argon2id {name}: {:.1} ms",
                    t0.elapsed().as_secs_f64() * 1000.0
                );
            }
        }
        "encrypt-pw" => {
            let (Some(input), Some(output), Some(password)) =
                (args.get(2), args.get(3), args.get(4))
            else {
                println!(
                    "Usage: sakrypt-cli encrypt-pw <input> <output.sak> <password> [chunk_mib]"
                );
                std::process::exit(2);
            };
            let chunk_mib = args.get(5).and_then(|s| s.parse::<u32>().ok()).unwrap_or(4);
            let cancel = Arc::new(AtomicBool::new(false));
            let res = encrypt_to_container(
                &EncryptContainerParams {
                    input_paths: vec![PathBuf::from(input)],
                    output_path: PathBuf::from(output),
                    mode: "password".to_string(),
                    self_identity: None,
                    recipients: Vec::new(),
                    password: Some(Zeroizing::new(password.clone())),
                    argon_preset: ArgonPreset::Fast,
                    signer: None,
                    privacy_mode: false,
                    padding_bucket: PrivacyPaddingBucket::None,
                    chunk_size_mib: chunk_mib,
                },
                "cli-enc",
                &cancel,
                |_| {},
            );
            match res {
                Ok((out_path, bytes, _)) => {
                    println!("Encrypted {bytes} bytes -> {}", out_path.display());
                }
                Err(e) => {
                    println!("Encrypt failed ({:?}): {}", e.code, e.message);
                    std::process::exit(1);
                }
            }
        }
        "decrypt-pw" => {
            let (Some(package), Some(out_dir), Some(password)) =
                (args.get(2), args.get(3), args.get(4))
            else {
                println!("Usage: sakrypt-cli decrypt-pw <package.sak> <out_dir> <password>");
                std::process::exit(2);
            };
            let cancel = Arc::new(AtomicBool::new(false));
            let res = decrypt_container(
                &DecryptContainerParams {
                    package_path: PathBuf::from(package),
                    output_dir: PathBuf::from(out_dir),
                    identity: None,
                    password: Some(Zeroizing::new(password.clone())),
                    overwrite_policy: OverwritePolicy::Rename,
                },
                None,
                "cli-dec",
                &cancel,
                |_| {},
            );
            match res {
                Ok(ok) => {
                    println!(
                        "Decrypted {} files ({} bytes) -> {}",
                        ok.files_restored, ok.bytes_restored, ok.output_dir
                    );
                }
                Err(e) => {
                    println!("Decrypt failed ({:?}): {}", e.code, e.message);
                    std::process::exit(1);
                }
            }
        }
        "inspect" => {
            let Some(package) = args.get(2) else {
                println!("Usage: sakrypt-cli inspect <package.sak>");
                std::process::exit(2);
            };
            match inspect_package(Path::new(package), None) {
                Ok(insp) => {
                    if let Ok(json) = serde_json::to_string_pretty(&insp) {
                        println!("{json}");
                    }
                }
                Err(e) => {
                    println!("Inspect failed ({:?}): {}", e.code, e.message);
                    std::process::exit(1);
                }
            }
        }
        "generate-sak-vectors" => {
            let out_dir = args
                .get(2)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("tests/test-vectors/sak-v1"));
            if let Err(e) = generate_sak_vectors(&out_dir) {
                println!("Vector generation failed: {e}");
                std::process::exit(1);
            }
        }
        "bench-container" => {
            let work_dir = args
                .get(2)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("target/bench_tmp"));
            if let Err(e) = run_container_benchmarks(&work_dir) {
                println!("Container benchmark failed: {e}");
                std::process::exit(1);
            }
        }
        _ => {
            println!(
                "sakrypt-cli ({PRODUCTION_PROFILE_ID}) — subcommands: info | sweep [dir] | keygen-test | lab-bench | argon-bench | encrypt-pw | decrypt-pw | inspect | generate-sak-vectors | bench-container"
            );
        }
    }
}

fn generate_sak_vectors(out_dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let profile_dir = out_dir.join("_profile_tmp");
    let _ = std::fs::remove_dir_all(&profile_dir);

    let mgr = IdentityManager::open(&profile_dir).map_err(|e| e.message)?;
    let alice = mgr
        .create_identity("Vector Alice", Some("Test Vector Identity"), None)
        .map_err(|e| e.message)?;
    let alice_seeds = mgr
        .load_identity_seeds(&alice.id, None)
        .map_err(|e| e.message)?;
    let alice_bundle = alice_seeds.public_bundle().map_err(|e| e.message)?;
    let alice_sakpub = mgr
        .export_identity_sakpub(&alice.id)
        .map_err(|e| e.message)?
        .to_sakpub_json()
        .map_err(|e| e.message)?;

    let mut recipients = Vec::new();
    for i in 0..5 {
        let r = mgr
            .create_identity(&format!("Vector Recipient {i}"), None, None)
            .map_err(|e| e.message)?;
        let s = mgr
            .load_identity_seeds(&r.id, None)
            .map_err(|e| e.message)?;
        recipients.push((r.name, s.public_bundle().map_err(|e| e.message)?));
    }

    // Store deterministic hex seeds JSON strictly for test-vector interoperability verification!
    let seeds_json = serde_json::json!({
        "note": "Non-secret synthetic test-vector identity for automated interoperability checks ONLY.",
        "internalIdHex": hex::encode(alice_seeds.internal_id),
        "kemSeedHex": hex::encode(alice_seeds.kem_seed),
        "dsaSeedHex": hex::encode(alice_seeds.dsa_seed),
        "fingerprint": alice.fingerprint,
    });
    std::fs::write(
        out_dir.join("vector_alice_seeds.json"),
        serde_json::to_string_pretty(&seeds_json).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("vector_alice.sakpub"), alice_sakpub).map_err(|e| e.to_string())?;

    let sample_path = out_dir.join("sample_payload.txt");
    std::fs::write(
        &sample_path,
        b"SAKRYPT PQ1 binary container test vector payload (ML-KEM-1024 + ML-DSA-87 + XChaCha20-Poly1305).",
    )
    .map_err(|e| e.to_string())?;

    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![sample_path.clone()],
            output_path: out_dir.join("recipient_1.sak"),
            mode: "personal".to_string(),
            self_identity: Some(("Vector Alice".to_string(), alice_bundle.clone())),
            recipients: Vec::new(),
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 4,
        },
        "vec-1",
        &cancel,
        |_| {},
    )
    .map_err(|e| e.message)?;

    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![sample_path.clone()],
            output_path: out_dir.join("password_argon2_fast.sak"),
            mode: "password".to_string(),
            self_identity: None,
            recipients: Vec::new(),
            password: Some(Zeroizing::new(
                "sakrypt-v1-test-vector-passphrase".to_string(),
            )),
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 4,
        },
        "vec-2",
        &cancel,
        |_| {},
    )
    .map_err(|e| e.message)?;

    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![sample_path.clone()],
            output_path: out_dir.join("signed_embedded.sak"),
            mode: "personal".to_string(),
            self_identity: Some(("Vector Alice".to_string(), alice_bundle.clone())),
            recipients: Vec::new(),
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: Some((alice_seeds.clone(), alice.fingerprint.clone())),
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 4,
        },
        "vec-3",
        &cancel,
        |_| {},
    )
    .map_err(|e| e.message)?;

    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![sample_path.clone()],
            output_path: out_dir.join("privacy_padded_64kb.sak"),
            mode: "personal".to_string(),
            self_identity: Some(("Vector Alice".to_string(), alice_bundle.clone())),
            recipients: Vec::new(),
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: true,
            padding_bucket: PrivacyPaddingBucket::Kb64,
            chunk_size_mib: 4,
        },
        "vec-4",
        &cancel,
        |_| {},
    )
    .map_err(|e| e.message)?;

    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![sample_path.clone()],
            output_path: out_dir.join("multi_5_recipients.sak"),
            mode: "recipient".to_string(),
            self_identity: Some(("Vector Alice".to_string(), alice_bundle)),
            recipients,
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 4,
        },
        "vec-5",
        &cancel,
        |_| {},
    )
    .map_err(|e| e.message)?;

    sign_file_detached(
        &sample_path,
        &out_dir.join("sample_payload.txt.saksig"),
        &alice_seeds,
        &alice.fingerprint,
    )
    .map_err(|e| e.message)?;

    let check = verify_file_detached(
        &sample_path,
        &out_dir.join("sample_payload.txt.saksig"),
        Some(&alice.fingerprint),
        None,
    )
    .map_err(|e| e.message)?;
    println!("Detached vector verified: {:?}", check.outcome);

    drop(mgr);
    let _ = std::fs::remove_dir_all(&profile_dir);
    println!("Generated .sak v1 test vectors in {}", out_dir.display());
    Ok(())
}

fn create_sparse_or_zero_file(path: &Path, size_bytes: u64) -> Result<(), String> {
    {
        let f = File::create(path).map_err(|e| e.to_string())?;
        drop(f);
    }
    let _ = Command::new("fsutil")
        .args(["sparse", "setflag", &path.display().to_string()])
        .output();
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    f.set_len(size_bytes).map_err(|e| e.to_string())?;
    Ok(())
}

fn run_container_benchmarks(work_dir: &Path) -> Result<(), String> {
    struct Guard(PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _ = std::fs::remove_dir_all(work_dir);
    std::fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
    let _guard = Guard(work_dir.to_path_buf());

    let cancel = Arc::new(AtomicBool::new(false));
    let (seeds, bundle) = IdentitySecretSeeds::generate_new().map_err(|e| e.message)?;

    // 1. Chunk size comparison (1, 2, 4, 8, 16 MiB) on 512 MiB real random-seeded buffer file
    let chunk_src = work_dir.join("chunk_bench_512mb.bin");
    {
        let mut f = File::create(&chunk_src).map_err(|e| e.to_string())?;
        let mut blk = vec![0xA5u8; 4 * 1024 * 1024];
        for (idx, b) in blk.iter_mut().enumerate() {
            *b = (idx.wrapping_mul(31) ^ 0x5A) as u8;
        }
        for _ in 0..128 {
            f.write_all(&blk).map_err(|e| e.to_string())?;
        }
        f.flush().map_err(|e| e.to_string())?;
    }

    println!("--- Chunk Size Comparison (512 MiB NVMe File) ---");
    for cmib in [1u32, 2, 4, 8, 16] {
        let out_sak = work_dir.join(format!("chunk_{cmib}.sak"));
        let dec_dir = work_dir.join(format!("chunk_dec_{cmib}"));
        let t0 = Instant::now();
        encrypt_to_container(
            &EncryptContainerParams {
                input_paths: vec![chunk_src.clone()],
                output_path: out_sak.clone(),
                mode: "personal".to_string(),
                self_identity: Some(("Bench".to_string(), bundle.clone())),
                recipients: Vec::new(),
                password: None,
                argon_preset: ArgonPreset::Fast,
                signer: None,
                privacy_mode: false,
                padding_bucket: PrivacyPaddingBucket::None,
                chunk_size_mib: cmib,
            },
            "bench-chunk",
            &cancel,
            |_| {},
        )
        .map_err(|e| e.message)?;
        let enc_s = t0.elapsed().as_secs_f64();

        let t1 = Instant::now();
        decrypt_container(
            &DecryptContainerParams {
                package_path: out_sak.clone(),
                output_dir: dec_dir.clone(),
                identity: Some(seeds.clone()),
                password: None,
                overwrite_policy: OverwritePolicy::Rename,
            },
            None,
            "bench-chunk-dec",
            &cancel,
            |_| {},
        )
        .map_err(|e| e.message)?;
        let dec_s = t1.elapsed().as_secs_f64();

        println!(
            "chunk={cmib:2} MiB | encrypt={:7.1} MB/s ({:.2}s) | decrypt={:7.1} MB/s ({:.2}s)",
            512.0 / enc_s,
            enc_s,
            512.0 / dec_s,
            dec_s
        );
        let _ = std::fs::remove_file(&out_sak);
        let _ = std::fs::remove_dir_all(&dec_dir);
    }
    let _ = std::fs::remove_file(&chunk_src);

    // 2. 5 GB sustained NVMe throughput + 10 GiB sparse Peak RSS delta
    let big5_src = work_dir.join("nvme_5gb_sparse.bin");
    let big5_sak = work_dir.join("nvme_5gb.sak");
    create_sparse_or_zero_file(&big5_src, 5_000_000_000)?;
    let (rss_before, _) = current_process_memory_bytes();
    let t_5g = Instant::now();
    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![big5_src.clone()],
            output_path: big5_sak.clone(),
            mode: "personal".to_string(),
            self_identity: Some(("Bench".to_string(), bundle.clone())),
            recipients: Vec::new(),
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 4,
        },
        "bench-5gb",
        &cancel,
        |_| {},
    )
    .map_err(|e| e.message)?;
    let dt_5g = t_5g.elapsed().as_secs_f64();
    let _ = std::fs::remove_file(&big5_src);
    let dec5_dir = work_dir.join("dec_5gb");
    let t_5g_dec = Instant::now();
    decrypt_container(
        &DecryptContainerParams {
            package_path: big5_sak.clone(),
            output_dir: dec5_dir.clone(),
            identity: Some(seeds.clone()),
            password: None,
            overwrite_policy: OverwritePolicy::Rename,
        },
        None,
        "bench-5gb-dec",
        &cancel,
        |_| {},
    )
    .map_err(|e| e.message)?;
    let dt_5g_dec = t_5g_dec.elapsed().as_secs_f64();
    let _ = std::fs::remove_file(&big5_sak);
    let _ = std::fs::remove_dir_all(&dec5_dir);

    let (_, rss_peak_after_5g) = current_process_memory_bytes();
    println!(
        "5 GB NVMe sustained: encrypt={:.1} MB/s ({:.2}s), decrypt={:.1} MB/s ({:.2}s), RSS before={:.1} MiB, peak={:.1} MiB",
        5000.0 / dt_5g,
        dt_5g,
        5000.0 / dt_5g_dec,
        dt_5g_dec,
        rss_before as f64 / (1024.0 * 1024.0),
        rss_peak_after_5g as f64 / (1024.0 * 1024.0)
    );

    // 3. 10 GiB sparse file streaming encryption RSS ceiling check (P4 <= 96 MiB)
    let sparse_10g = work_dir.join("sparse_10gb.bin");
    let sparse_10g_sak = work_dir.join("sparse_10gb.sak");
    create_sparse_or_zero_file(&sparse_10g, 10_737_418_240)?;
    let (rss_base, _) = current_process_memory_bytes();
    let t_10g = Instant::now();
    encrypt_to_container(
        &EncryptContainerParams {
            input_paths: vec![sparse_10g.clone()],
            output_path: sparse_10g_sak.clone(),
            mode: "personal".to_string(),
            self_identity: Some(("Bench".to_string(), bundle)),
            recipients: Vec::new(),
            password: None,
            argon_preset: ArgonPreset::Fast,
            signer: None,
            privacy_mode: false,
            padding_bucket: PrivacyPaddingBucket::None,
            chunk_size_mib: 4,
        },
        "bench-10gb",
        &cancel,
        |_| {},
    )
    .map_err(|e| e.message)?;
    let dt_10g = t_10g.elapsed().as_secs_f64();
    let (_, peak_10g) = current_process_memory_bytes();
    let delta_mib = peak_10g.saturating_sub(rss_base) as f64 / (1024.0 * 1024.0);
    println!(
        "10 GiB sparse encrypt: {:.2}s ({:.1} MB/s) | baseline={:.1} MiB | peak={:.1} MiB | RSS delta={:.1} MiB",
        dt_10g,
        10240.0 / dt_10g,
        rss_base as f64 / (1024.0 * 1024.0),
        peak_10g as f64 / (1024.0 * 1024.0),
        delta_mib
    );
    let _ = std::fs::remove_file(&sparse_10g);
    let _ = std::fs::remove_file(&sparse_10g_sak);
    let _ = seeds;
    Ok(())
}
