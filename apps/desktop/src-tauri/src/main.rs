//! Windows desktop executable entry point for SAKRYPT.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if sakrypt_desktop_lib::run().is_err() {
        std::process::exit(1);
    }
}
