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

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![pipe_call, service_status])
        .run(tauri::generate_context!())
        .expect("error while running Aegis EDR");
}
