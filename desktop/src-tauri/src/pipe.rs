//! Minimal client for the `aegis-service` named-pipe protocol.
//!
//! The UI never talks to TCP: every call becomes one length-prefixed JSON
//! frame on `\\.\pipe\aegis-edr-control`.

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

/// Default control pipe installed by `aegis-service`.
pub const CONTROL_PIPE: &str = r"\\.\pipe\aegis-edr-control";

const MAX_FRAME: usize = 8 * 1024 * 1024;

#[derive(Serialize)]
struct Request<'a> {
    id: &'a str,
    method: &'a str,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Reply {
    #[serde(default)]
    status: u16,
    #[serde(default)]
    body: serde_json::Value,
    #[serde(default)]
    error: Option<String>,
}

/// Perform one request/response round-trip.
pub fn call(
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, serde_json::Value), String> {
    let parsed = match body {
        Some(raw) if !raw.trim().is_empty() => Some(
            serde_json::from_str::<serde_json::Value>(raw)
                .map_err(|e| format!("invalid request body: {e}"))?,
        ),
        _ => None,
    };

    let payload = serde_json::to_vec(&Request {
        id: "1",
        method,
        path,
        body: parsed,
    })
    .map_err(|e| format!("encode request: {e}"))?;

    if payload.len() > MAX_FRAME {
        return Err("request too large".into());
    }

    let mut stream = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(CONTROL_PIPE)
        .map_err(|e| format!("Aegis service is not reachable ({e})"))?;

    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    stream
        .write_all(&frame)
        .map_err(|e| format!("pipe write: {e}"))?;
    stream.flush().ok();

    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("pipe read header: {e}"))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err("invalid response frame".into());
    }

    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|e| format!("pipe read body: {e}"))?;

    let reply: Reply = serde_json::from_slice(&buf).map_err(|e| format!("decode response: {e}"))?;
    if let Some(err) = reply.error {
        return Err(err);
    }
    Ok((reply.status, reply.body))
}
