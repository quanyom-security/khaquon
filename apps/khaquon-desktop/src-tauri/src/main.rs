#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Tauri shell of Khaquon Desktop. All logic lives in `khaquon-desktop-core`.
//!
//! The page never supplies a file path. Paths come from native dialogs opened
//! here, or from a file dropped on the window, and stay in `AppState`.

mod commands;
mod state;
mod tray;

use state::AppState;
use tauri::{DragDropEvent, Emitter, Manager, WindowEvent};

fn main() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            tray::show_window(app)
        }))
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::get_overview,
            commands::pick_target,
            commands::run_audit,
            commands::check_skill,
            commands::export_report,
            commands::list_packs,
            commands::import_pack,
            commands::remove_pack,
            commands::start_proxy,
            commands::stop_proxy,
            commands::kill_proxy,
            commands::reset_kill,
            commands::proxy_snapshot,
            commands::run_redteam,
            commands::verify_receipts,
            commands::save_vpc_url,
            commands::import_entitlement,
            commands::remove_entitlement,
            commands::export_evidence,
            commands::preview_wrap,
        ])
        .setup(|app| {
            app.manage(AppState::new(app.path().app_local_data_dir()?));
            tray::install(app.handle())?;
            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) => {
                let state = window.state::<AppState>();
                if let Some(target) = paths.first().and_then(|p| state.set_target(p).ok()) {
                    let _ = window.emit("target-changed", target);
                }
            }
            // Closing the window must not silently stop a running proxy.
            WindowEvent::CloseRequested { api, .. }
                if window.state::<AppState>().proxy.status().running =>
            {
                api.prevent_close();
                let _ = window.hide();
            }
            _ => {}
        })
        .run(tauri::generate_context!());
    if let Err(e) = app {
        eprintln!("Khaquon Desktop could not start: {e}");
        std::process::exit(1);
    }
}
