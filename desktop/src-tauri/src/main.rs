#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod pipe;

use serde::Serialize;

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

/// Cheap liveness probe used by the first-run / repair screen.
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

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![pipe_call, service_status, save_text])
        .run(tauri::generate_context!())
        .expect("error while running Aegis EDR");
}
