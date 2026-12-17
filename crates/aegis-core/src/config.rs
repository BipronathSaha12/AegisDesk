use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Host agent & GUI shared configuration with strict resource ceilings and secure defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostConfig {
    pub display_name: String,
    pub signaling_url: String,
    pub direct_ws_bind: Option<String>,
    pub quic_bind: String,
    pub data_dir: PathBuf,

    /// Low-Spec / Office Mode: reduces FPS cap (15 FPS), lowers idle rate (2 FPS),
    /// prefers RGB565 + LZ4 for static tiles, and hides remote wallpaper during session.
    pub low_spec_mode: bool,

    /// Unattended access is DISABLED by default and requires explicit OS-level opt-in,
    /// an Argon2id password hash, and a TOTP 2FA secret.
    pub unattended_enabled: bool,
    pub unattended_password_hash: Option<String>,
    pub unattended_totp_secret_b32: Option<String>,

    /// Hard upper bound on reusable frame & tile buffer allocation (< 50 MB RAM budget).
    pub max_capture_buffer_bytes: usize,
    pub max_file_transfer_bytes: u64,
}

impl Default for HostConfig {
    fn default() -> Self {
        let data_dir = default_data_dir();
        Self {
            display_name: default_hostname(),
            signaling_url: "ws://127.0.0.1:8080/ws".to_string(),
            direct_ws_bind: Some("127.0.0.1:9001".to_string()),
            quic_bind: "0.0.0.0:0".to_string(),
            data_dir,
            low_spec_mode: false,
            unattended_enabled: false,
            unattended_password_hash: None,
            unattended_totp_secret_b32: None,
            max_capture_buffer_bytes: 32 * 1024 * 1024,
            max_file_transfer_bytes: 256 * 1024 * 1024,
        }
    }
}

pub fn default_ipc_endpoint() -> String {
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
        let clean: String = user.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        format!(r"\\.\pipe\aegisdesk-ipc-{clean}")
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_string());
        let user = std::env::var("USER").unwrap_or_else(|_| "user".to_string());
        let clean: String = user.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        format!("{base}/aegisdesk-ipc-{clean}.sock")
    }
}

fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        if !local_app_data.trim().is_empty() {
            return PathBuf::from(local_app_data).join("AegisDesk");
        }
    }
    #[cfg(not(windows))]
    if let Ok(xdg_data) = std::env::var("XDG_DATA_HOME") {
        if !xdg_data.trim().is_empty() {
            return PathBuf::from(xdg_data).join("aegisdesk");
        }
    } else if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".aegisdesk");
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".aegisdesk")
}

fn default_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "AegisHost".to_string())
}
