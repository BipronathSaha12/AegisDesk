use crate::crypto::secrets::{seal_secret_bytes, unseal_secret_bytes};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostStatusSnapshot {
    pub device_id: u32,
    pub formatted_id: String,
    pub fingerprint_hex: String,
    pub one_time_pin: Option<String>,
    pub pin_ttl_secs: u64,
    pub low_spec_mode: bool,
    pub active_sessions: u32,
    pub quic_port: u16,
    pub direct_ws: String,
    pub signaling_connected: bool,
    #[serde(default)]
    pub signaling_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentPromptEvent {
    pub request_id: u64,
    pub requester_name: String,
    pub remote_device_id: u32,
    pub remote_fingerprint_hex: String,
    pub short_auth_code: String,
    pub requested_perms: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum IpcRequest {
    Auth { token_hex: String },
    GetStatus,
    RegeneratePin,
    SetLowSpec { enabled: bool },
    SetSignalingUrl { url: String },
    EmergencyKill,
    ConsentReply {
        request_id: u64,
        accepted: bool,
        granted_perms: u8,
    },
    PollConsentPrompt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum IpcResponse {
    Ok,
    Err { message: String },
    Status(HostStatusSnapshot),
    PendingConsent { prompt: Option<ConsentPromptEvent> },
}

/// Loads or creates a 256-bit per-user local IPC secret cookie (DPAPI-sealed on Windows).
pub fn load_or_create_ipc_token(path: &Path) -> std::io::Result<String> {
    if path.exists() {
        let raw = fs::read(path)?;
        if let Ok((plain, _)) = unseal_secret_bytes(&raw) {
            if plain.len() == 32 {
                return Ok(hex::encode(plain));
            }
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let sealed = seal_secret_bytes(&bytes)?;
    fs::write(path, sealed)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(hex::encode(bytes))
}

pub fn constant_time_token_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}
