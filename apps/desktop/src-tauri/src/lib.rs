//! Thin Tauri 2 host library for SAKRYPT.

pub mod commands;
pub mod state;

use std::path::PathBuf;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager};

use state::AppState;

fn resolve_data_dir(app: &tauri::App) -> (PathBuf, bool) {
    if let Ok(exe_path) = std::env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
    {
        let marker = exe_dir.join("sakrypt.portable");
        if marker.exists() {
            return (exe_dir.join("sakrypt-data"), true);
        }
    }
    let dir = app
        .path()
        .app_local_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("sakrypt"));
    (dir, false)
}

fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "Show SAKRYPT", true, None::<&str>)?;
    let lock_item = MenuItem::with_id(app, "lock_all", "Lock All Vaults", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &lock_item, &quit_item])?;

    let mut builder = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("SAKRYPT — Offline PQ Encryption")
        .show_menu_on_left_click(false)
        .on_menu_event(|app_handle, event| match event.id.as_ref() {
            "show" => {
                if let Some(win) = app_handle.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
            }
            "lock_all" => {
                let _ = app_handle.emit("sakrypt://vaults-locked", ());
            }
            "quit" => {
                app_handle.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app_handle = tray.app_handle();
                if let Some(win) = app_handle.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder.build(app)?;
    Ok(())
}

/// Boots the Tauri 2 application, registers IPC commands, and cleans up stale temp artifacts.
///
/// # Errors
///
/// Returns a [`tauri::Error`] if the WebView2 shell or tray fails to initialize.
pub fn run() -> tauri::Result<()> {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .setup(|app| {
            let (data_dir, portable_mode) = resolve_data_dir(app);
            let _ = std::fs::create_dir_all(&data_dir);
            let staging_dir = data_dir.join("staging");
            let _ = std::fs::create_dir_all(&staging_dir);
            let _ = sakrypt_core::sweep_stale_temp_files(&staging_dir);
            let _ = sakrypt_core::container::sweep_decrypt_staging_dirs(&staging_dir);

            let state = AppState::new(data_dir, portable_mode)
                .map_err(|e| std::io::Error::other(e.message))?;
            app.manage(state);
            setup_tray(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                if state.should_minimize_to_tray() {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_runtime_info,
            commands::sweep_temp_files,
            commands::set_native_frame,
            commands::set_minimize_to_tray,
            commands::lock_all_vaults,
            commands::list_identities,
            commands::create_identity,
            commands::rename_identity,
            commands::set_identity_archived,
            commands::delete_identity,
            commands::export_identity_bundles,
            commands::export_identity_to_file,
            commands::list_contacts,
            commands::import_contact_bundle,
            commands::import_contact_from_file,
            commands::verify_contact,
            commands::update_contact_meta,
            commands::delete_contact,
            commands::inspect_inputs_cmd,
            commands::inspect_package_cmd,
            commands::start_encrypt_job,
            commands::start_decrypt_job,
            commands::cancel_job,
            commands::sign_file_detached_cmd,
            commands::verify_file_detached_cmd,
            commands::verify_embedded_sak_cmd,
            commands::export_verification_report_cmd,
            commands::get_settings,
            commands::save_settings_cmd,
            commands::list_operations,
            commands::clear_operations,
            commands::export_diagnostics_file,
            commands::verify_offline_update_file,
            commands::reset_app_data,
            commands::create_vault_cmd,
            commands::open_vault_cmd,
            commands::list_vaults_cmd,
            commands::unlock_vault_cmd,
            commands::lock_vault_cmd,
            commands::list_vault_items_cmd,
            commands::add_vault_files_cmd,
            commands::extract_vault_item_cmd,
            commands::remove_vault_item_cmd,
            commands::verify_vault_integrity_cmd,
            commands::delete_vault_cmd,
            commands::export_sakkey_backup_cmd,
            commands::preview_sakkey_backup_cmd,
            commands::restore_sakkey_backup_cmd,
            commands::get_security_audit_summary,
            commands::run_lab_benchmarks_cmd,
        ])
        .run(tauri::generate_context!())
}
