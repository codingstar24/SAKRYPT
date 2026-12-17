//! Thin CLI test harness for `sakrypt-core` (Phase 0–4 verification).

#![allow(clippy::print_stdout)]

use std::path::PathBuf;

use sakrypt_core::kdf::{ArgonPreset, derive_argon2id_key};
use sakrypt_core::lab_bench::run_lab_benchmarks;
use sakrypt_core::pqc::IdentitySecretSeeds;
use sakrypt_core::{PRODUCTION_PROFILE_ID, runtime_info, sweep_stale_temp_files};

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
                let t0 = std::time::Instant::now();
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
        _ => {
            println!(
                "sakrypt-cli ({PRODUCTION_PROFILE_ID}) — subcommands: info | sweep [dir] | keygen-test | lab-bench | argon-bench"
            );
        }
    }
}
