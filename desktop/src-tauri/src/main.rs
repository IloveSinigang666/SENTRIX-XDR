#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod pipe;

use serde::Serialize;
use std::os::windows::process::CommandExt;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Serialize)]
struct PipeReply {
    status: u16,
    body: serde_json::Value,
}

/// One request to the local control-plane service over its named pipe.
#[tauri::command]
async fn pipe_call(
    method: String,
    path: String,
    body: Option<String>,
) -> Result<PipeReply, String> {
    tauri::async_runtime::spawn_blocking(move || pipe::call(&method, &path, body.as_deref()))
        .await
        .map_err(|e| e.to_string())?
        .map(|(status, body)| PipeReply { status, body })
}

/// Cheap liveness probe used by the boot loop and the repair screen.
#[tauri::command]
async fn service_status() -> bool {
    tauri::async_runtime::spawn_blocking(|| pipe::call("GET", "/healthz", None).is_ok())
        .await
        .unwrap_or(false)
}

/// Save a CSV export (or any text payload) through a native save dialog.
#[tauri::command]
async fn save_text(default_name: String, contents: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = rfd::FileDialog::new()
            .set_file_name(&default_name)
            .save_file()
            .ok_or_else(|| "cancelled".to_string())?;
        std::fs::write(&path, contents.as_bytes())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(path.display().to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/* ---- service bring-up -------------------------------------------------- */

/// Is the `aegis-edr` Windows service registered? (installed mode)
fn service_installed() -> bool {
    let out = std::process::Command::new("sc.exe")
        .args(["query", "aegis-edr"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    matches!(out.map(|o| o.status.code() == Some(0)), Ok(true))
}

/// Start the registered service. The installer's DACL lets interactive
/// users start/stop, so this works without elevation.
fn start_installed_service() {
    let _ = std::process::Command::new("net.exe")
        .args(["start", "aegis-edr"])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

/// Portable mode: launch the bundled control plane as a detached child.
/// It keeps running after the window closes (the next launch reuses it).
fn spawn_bundled_service(app: &tauri::AppHandle) {
    for candidate in service_candidates(app) {
        if !candidate.exists() {
            continue;
        }
        match std::process::Command::new(&candidate)
            .arg("-console")
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        {
            Ok(_) => {
                eprintln!("launched control plane: {}", candidate.display());
                return;
            }
            Err(e) => eprintln!("launch {} failed: {e}", candidate.display()),
        }
    }
    eprintln!("no aegis-service.exe found to launch");
}

fn service_candidates(app: &tauri::AppHandle) -> Vec<std::path::PathBuf> {
    let mut v = Vec::new();
    if let Ok(res) = app.path().resource_dir() {
        v.push(res.join("aegis-service.exe"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            v.push(dir.join("resources").join("aegis-service.exe"));
            v.push(dir.join("aegis-service.exe"));
        }
    }
    // dev fallbacks (tauri dev runs from src-tauri; dev.mjs builds into service/bin)
    if let Ok(cwd) = std::env::current_dir() {
        v.push(cwd.join("../../service/bin/aegis-service.exe"));
        v.push(cwd.join("../../../service/bin/aegis-service.exe"));
        v.push(cwd.join("service/bin/aegis-service.exe"));
    }
    v
}

/// Show and focus the main window (tray click, second launch, menu).
fn show_main(app: &tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn main() {
    tauri::Builder::default()
        // must be the first plugin: a second launch just focuses the window
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .on_window_event(|window, event| {
            // Docker-style close: X hides to the tray, the app keeps running
            // (the service is a separate process and unaffected either way).
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .setup(|app| {
            // tray icon: left click reopens, right-click menu has Open/Quit
            let open_item = MenuItem::with_id(app, "open", "Open dashboard", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit (service keeps running)", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &quit_item])?;
            let tray = TrayIconBuilder::with_id("kyo-tray")
                .icon(app.default_window_icon().expect("app icon").clone())
                .tooltip("Kyo EDR — protecting this device")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main(tray.app_handle());
                    }
                })
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => show_main(app),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;
            // keep the tray alive for the app lifetime
            app.manage(tray);

            // Bring the control plane up before the UI needs it: if a service
            // is registered, start it (works unelevated via the DACL);
            // otherwise launch the bundled one (portable run).
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                if pipe::call("GET", "/healthz", None).is_ok() {
                    return; // already running (installed service or previous run)
                }
                if service_installed() {
                    start_installed_service();
                } else {
                    spawn_bundled_service(&handle);
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![pipe_call, service_status, save_text])
        .run(tauri::generate_context!())
        .expect("error while running Kyo EDR");
}
