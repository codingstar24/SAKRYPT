//! Thin CLI test harness for `sakrypt-core` (Phase 0–4 verification).

#![allow(clippy::print_stdout)]

use std::path::PathBuf;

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
        _ => {
            println!("sakrypt-cli ({PRODUCTION_PROFILE_ID}) — subcommands: info | sweep [dir]");
        }
    }
}
