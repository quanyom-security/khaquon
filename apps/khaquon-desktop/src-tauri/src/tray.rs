use crate::state::AppState;
use std::time::Duration;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

const TRAY_ID: &str = "main";
const REFRESH: Duration = Duration::from_secs(30);

pub fn show_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

pub fn install(app: &AppHandle) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "Open Khaquon Desktop", true, None::<&str>)?;
    let kill = MenuItem::with_id(app, "kill", "Emergency stop", true, None::<&str>)?;
    let stop = MenuItem::with_id(app, "stop", "Stop proxy", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let line = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&show, &kill, &stop, &line, &quit])?;
    let mut tray = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_window(app),
            "kill" => {
                app.state::<AppState>().proxy.kill();
                changed(app);
            }
            "stop" => stop_then(app, changed),
            "quit" => stop_then(app, |app| app.exit(0)),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;

    let app = app.clone();
    std::thread::spawn(move || loop {
        refresh(&app);
        std::thread::sleep(REFRESH);
    });
    Ok(())
}

/// Stopping waits for running calls, so it must not block the event loop.
fn stop_then(app: &AppHandle, then: impl FnOnce(&AppHandle) + Send + 'static) {
    let app = app.clone();
    std::thread::spawn(move || {
        let _ = app.state::<AppState>().proxy.stop();
        then(&app);
    });
}

/// Tell the page and the tray that the proxy state changed.
pub fn changed(app: &AppHandle) {
    let _ = app.emit("proxy-changed", ());
    refresh(app);
}

pub fn refresh(app: &AppHandle) {
    let state = app.state::<AppState>();
    let status = state.proxy.status();
    let mut text = String::from(match (status.killed, status.running) {
        (true, _) => "Khaquon: emergency stop active",
        (false, true) => "Khaquon: proxy running",
        (false, false) => "Khaquon: proxy stopped",
    });
    match state.policies.list() {
        Ok(packs) => {
            let drifted = packs.iter().filter(|p| p.drift).count();
            if drifted > 0 {
                text.push_str(&format!("\nPolicy packs changed on disk: {drifted}"));
            }
        }
        Err(_) => text.push_str("\nPolicy packs cannot be read"),
    }
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(text));
    }
}
